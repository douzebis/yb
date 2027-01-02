// SPDX-FileCopyrightText: 2026, 2027 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
//
// SPDX-License-Identifier: MIT

//! Pairing the two sides of a YubiKey (spec 0028, "Finding the FIDO2 side
//! of the selected YubiKey").
//!
//! A YubiKey appears as a PIV reader and a FIDO2 device with nothing in
//! common.  yb has selected the PIV side, so it knows the serial; this
//! module finds the FIDO2 device of the same key:
//!
//! 1. the device whose serial (Yubico's vendor command) is the target's;
//! 2. else, with one YubiKey on each side, that device;
//! 3. else, touch selection: every candidate blinks, the one touched is
//!    used (no PIN, so no attempt is spent on the wrong key);
//! 4. else refuse.
//!
//! The PIN is never sent to several devices in turn.

use super::{Device, DeviceInfo, YUBICO_VENDOR_ID};
use crate::piv::{DeviceFamily, DeviceInfo as PivDevice};
use anyhow::Result;
use std::time::{Duration, Instant};

/// What a candidate FIDO2 device says about its serial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialProbe {
    /// The serial the device reports.
    Is(u32),
    /// The device does not report one, or it cannot be read here (no
    /// vendor command on this platform, or no permission).
    Unknown,
}

/// The pairing decision, from the candidates' serials alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pairing {
    /// The candidate at this position.
    Device(usize),
    /// Ask the user to touch one of these candidates.
    Touch(Vec<usize>),
    /// None can be the target.
    NotFound,
}

/// Decide which FIDO2 candidate is the YubiKey with `serial`, given the
/// candidates' serial probes and the number of YubiKeys seen on the PIV
/// side.
pub fn decide(serial: u32, probes: &[SerialProbe], piv_yubikeys: usize) -> Pairing {
    if let Some(i) = probes.iter().position(|p| *p == SerialProbe::Is(serial)) {
        return Pairing::Device(i);
    }
    // Candidates that could still be the target: those whose serial is
    // unknown (a known, different serial rules a device out).
    let unknown: Vec<usize> = probes
        .iter()
        .enumerate()
        .filter(|(_, p)| **p == SerialProbe::Unknown)
        .map(|(i, _)| i)
        .collect();
    match unknown.len() {
        0 => Pairing::NotFound,
        1 if probes.len() == 1 && piv_yubikeys == 1 => Pairing::Device(unknown[0]),
        _ => Pairing::Touch(unknown),
    }
}

/// The Yubico FIDO2 devices connected.
pub fn yubikeys() -> Result<Vec<DeviceInfo>> {
    Ok(super::list_devices()?
        .into_iter()
        .filter(|d| d.vendor_id == YUBICO_VENDOR_ID)
        .collect())
}

/// The candidates no other program holds (spec 0066 S3.9.2 rule 3):
/// `NoDevice` when there are none, `Busy` when others hold them all.
fn free(candidates: Vec<DeviceInfo>) -> Result<Vec<DeviceInfo>> {
    if candidates.is_empty() {
        return Err(super::Fido2Error::NoDevice.into());
    }
    let free: Vec<DeviceInfo> = candidates
        .into_iter()
        .filter(|c| !super::probe::held_elsewhere(&c.path))
        .collect();
    if free.is_empty() {
        return Err(crate::runtime::Busy::Fido2Held.into());
    }
    Ok(free)
}

/// Read a device's serial, where the platform allows it.
pub fn probe_serial(info: &DeviceInfo) -> SerialProbe {
    #[cfg(target_os = "linux")]
    {
        // Sent to the device: inside the turn (spec 0066 S3.9.2).
        let Ok(_turn) = crate::runtime::turn::door() else {
            return SerialProbe::Unknown;
        };
        let read = super::hid::Hidraw::open(&info.path)
            .and_then(|mut ch| super::hid::read_serial(&mut ch));
        if let Ok(Some(serial)) = read {
            return SerialProbe::Is(serial);
        }
    }
    let _ = info;
    SerialProbe::Unknown
}

/// Wait for a touch on one of `devices` (each blinks), at most `timeout`;
/// return the position of the one touched.  No PIN is involved.
pub fn touch_select(devices: &[Device], timeout: Duration) -> Result<usize> {
    use crate::trace::{event, Event};
    event(Event::TouchStart);
    // Every request begun is cancelled, whatever happens: a request left
    // pending blocks an eToken (spec 0063).
    let mut begun = 0;
    let result = (|| {
        crate::cancel::Cancel::check(super::touch::touch_token().as_ref())?;
        for dev in devices {
            dev.touch_begin()?;
            begun += 1;
        }
        let start = Instant::now();
        let token = super::touch::touch_token();
        loop {
            for (i, dev) in devices.iter().enumerate() {
                if dev.touched(50)? {
                    return Ok(i);
                }
            }
            // The call's token, on every platform (spec 0066 S3.8).
            crate::cancel::Cancel::check(token.as_ref())?;
            if start.elapsed() >= timeout {
                return Err(super::Fido2Error::NoTouch.into());
            }
        }
    })();
    for dev in &devices[..begun] {
        dev.cancel();
    }
    event(Event::TouchEnd);
    result
}

/// Open the FIDO2 device of the selected PIV device, following the rules
/// above (spec 0054 S13.6: the family decides how).  `piv_same_family` is
/// the number of devices of that family on the PIV side;
/// `on_touch_select` is called before asking for a selection touch.
pub fn open_paired(
    device: &PivDevice,
    piv_same_family: usize,
    on_touch_select: &dyn Fn(),
) -> Result<Device> {
    match device.family {
        DeviceFamily::YubiKey => {
            open_yubikey(yubikey_serial(device)?, piv_same_family, on_touch_select)
        }
        DeviceFamily::ETokenFusion => open_etoken(device, piv_same_family),
    }
}

/// How to open again the FIDO2 device a pairing found, without asking a
/// selection touch again (spec 0066 S3.9.2 rule 2): its node, checked by
/// its serial before it is used.
#[derive(Clone, Debug)]
pub struct Paired {
    device: PivDevice,
    path: String,
}

/// [`open_paired`], and how to open the same device again.
pub fn open_paired_remembered(
    device: &PivDevice,
    piv_same_family: usize,
    on_touch_select: &dyn Fn(),
) -> Result<(Device, Paired)> {
    let dev = open_paired(device, piv_same_family, on_touch_select)?;
    let paired = Paired {
        device: device.clone(),
        path: dev.path().to_owned(),
    };
    Ok((dev, paired))
}

/// Open again the device of `paired`, after checking that its node is
/// still that key's: a YubiKey's serial, an eToken's USB serial, where the
/// platform tells them (else the node alone, which stays the key's while
/// it is plugged in).  `NoDevice` when it isn't.
pub fn open_again(paired: &Paired) -> Result<Device> {
    #[cfg(all(unix, feature = "test-fixture"))]
    if super::socket::socket_path().is_some() {
        // The tests' emulator: paired by its serial again, never by touch.
        return open_paired(&paired.device, 1, &|| {});
    }
    let info = DeviceInfo {
        path: paired.path.clone(),
        vendor_id: 0,
        product_id: 0,
    };
    match paired.device.family {
        DeviceFamily::YubiKey => {
            let serial = yubikey_serial(&paired.device)?;
            if let SerialProbe::Is(s) = probe_serial(&info) {
                if s != serial {
                    return Err(super::Fido2Error::NoDevice.into());
                }
            }
            Device::open(&paired.path)
        }
        DeviceFamily::ETokenFusion => {
            if let (Some(seen), Some(want)) = (usb_serial(&info), &paired.device.usb_serial) {
                if &seen != want {
                    return Err(super::Fido2Error::NoDevice.into());
                }
            }
            let dev = Device::open(&paired.path)?;
            dev.mark_etoken();
            dev.set_piv_reader(&paired.device.reader);
            Ok(dev)
        }
    }
}

/// [`open_paired`] when the device is identified without a touch; `None`
/// when a touch would be needed to choose.  For reports that must not ask
/// anything (`yb fsck`, spec 0045).
pub fn open_paired_without_touch(
    device: &PivDevice,
    piv_same_family: usize,
) -> Result<Option<Device>> {
    match device.family {
        DeviceFamily::YubiKey => open_without_touch(yubikey_serial(device)?, piv_same_family),
        // An eToken is never chosen by touch: same answer either way.
        DeviceFamily::ETokenFusion => open_etoken(device, piv_same_family).map(Some),
    }
}

/// The FIDO2 side of an eToken (spec 0054 S3): the device whose USB serial
/// is the PIV reader's; else, where the serial can't be read, the only
/// Thales FIDO2 device when there is only one eToken reader; else refuse,
/// asking to unplug the other eTokens.  Never by touch.
fn open_etoken(device: &PivDevice, piv_etokens: usize) -> Result<Device> {
    let dev = open_etoken_device(device, piv_etokens)?;
    // Its touch requests run as cycles (spec 0063).
    dev.mark_etoken();
    dev.set_piv_reader(&device.reader);
    Ok(dev)
}

fn open_etoken_device(device: &PivDevice, piv_etokens: usize) -> Result<Device> {
    #[cfg(all(unix, feature = "test-fixture"))]
    if let Some(path) = super::socket::socket_path() {
        // The tests' emulator stands for the only FIDO2 device.
        let dev = Device::open_with_io_path(&path, &super::socket::SOCKET_IO)?;
        if let Some(t) = super::socket::touch_timing() {
            dev.as_etoken_for_tests(t[0], t[1], t[2], t[3]);
        }
        return Ok(dev);
    }
    let vendors = device.family.profile().fido2_vendor_ids;
    let candidates: Vec<DeviceInfo> = super::list_devices()?
        .into_iter()
        .filter(|d| vendors.contains(&d.vendor_id))
        .collect();
    let candidates = if candidates.is_empty() {
        candidates
    } else {
        free(candidates)?
    };
    let serials: Vec<Option<String>> = candidates.iter().map(usb_serial).collect();
    match decide_by_usb_serial(device.usb_serial.as_deref(), &serials, piv_etokens) {
        Some(i) => Device::open(&candidates[i].path),
        None if candidates.is_empty() => Err(super::Fido2Error::NoDevice.into()),
        None => Err(
            crate::errors::YbError::new("can't tell which FIDO2 device is this eToken's")
                .fix("unplug the other eTokens and try again")
                .into(),
        ),
    }
}

/// Which candidate is the eToken with USB serial `target`: the one with
/// that serial; else, when no candidate's serial is known, the only one,
/// with one eToken on the PIV side.
pub fn decide_by_usb_serial(
    target: Option<&str>,
    serials: &[Option<String>],
    piv_etokens: usize,
) -> Option<usize> {
    if let Some(target) = target {
        if let Some(i) = serials.iter().position(|s| s.as_deref() == Some(target)) {
            return Some(i);
        }
    }
    match serials {
        [None] if piv_etokens == 1 => Some(0),
        _ => None,
    }
}

/// A FIDO2 device's USB serial, where the platform tells it: on Linux,
/// the `serial` of the hidraw device's USB parent in sysfs (the same USB
/// device as the PIV reader, spec 0054 S3).
pub fn usb_serial(info: &DeviceInfo) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let name = std::path::Path::new(&info.path).file_name()?;
        let device = std::path::Path::new("/sys/class/hidraw")
            .join(name)
            .join("device")
            .canonicalize()
            .ok()?;
        for dir in device.ancestors() {
            if dir.join("idVendor").is_file() {
                let serial = std::fs::read_to_string(dir.join("serial")).ok()?;
                let serial = serial.trim();
                return (!serial.is_empty()).then(|| serial.to_owned());
            }
        }
    }
    let _ = info;
    None
}

fn yubikey_serial(device: &PivDevice) -> Result<u32> {
    device
        .yubikey_serial()
        .ok_or_else(|| super::Fido2Error::NoDevice.into())
}

/// Open the FIDO2 device of the YubiKey with `serial`, following the rules
/// above.  `piv_yubikeys` is the number of YubiKeys on the PIV side;
/// `on_touch_select` is called before asking for a selection touch.
pub fn open_yubikey(
    serial: u32,
    piv_yubikeys: usize,
    on_touch_select: &dyn Fn(),
) -> Result<Device> {
    #[cfg(all(unix, feature = "test-fixture"))]
    if let Some(path) = super::socket::socket_path() {
        let open = || Device::open_with_io_path(&path, &super::socket::SOCKET_IO);
        return match decide(serial, &[emulator_probe(&path)?], piv_yubikeys) {
            Pairing::Device(_) => open(),
            Pairing::NotFound => Err(super::Fido2Error::NoDevice.into()),
            Pairing::Touch(_) => {
                let dev = open()?;
                on_touch_select();
                touch_select(std::slice::from_ref(&dev), Duration::from_secs(30))?;
                Ok(dev)
            }
        };
    }
    let candidates = free(yubikeys()?)?;
    let probes: Vec<SerialProbe> = candidates.iter().map(probe_serial).collect();
    match decide(serial, &probes, piv_yubikeys) {
        Pairing::Device(i) => Device::open(&candidates[i].path),
        Pairing::NotFound => Err(super::Fido2Error::NoDevice.into()),
        Pairing::Touch(indices) => {
            let devices = indices
                .iter()
                .map(|&i| Device::open(&candidates[i].path))
                .collect::<Result<Vec<_>>>()?;
            on_touch_select();
            let chosen = touch_select(&devices, Duration::from_secs(30))?;
            Ok(devices.into_iter().nth(chosen).expect("chosen among them"))
        }
    }
}

/// Open the FIDO2 device of the YubiKey with `serial` when the rules above
/// identify it without a touch (by serial, or the only YubiKey on each
/// side); `None` when a touch would be needed to choose.  For reports that
/// must not ask anything (`yb fsck`, spec 0045).
fn open_without_touch(serial: u32, piv_yubikeys: usize) -> Result<Option<Device>> {
    #[cfg(all(unix, feature = "test-fixture"))]
    if let Some(path) = super::socket::socket_path() {
        return match decide(serial, &[emulator_probe(&path)?], piv_yubikeys) {
            Pairing::Device(_) => {
                Device::open_with_io_path(&path, &super::socket::SOCKET_IO).map(Some)
            }
            Pairing::NotFound => Err(super::Fido2Error::NoDevice.into()),
            Pairing::Touch(_) => Ok(None),
        };
    }
    let candidates = free(yubikeys()?)?;
    let probes: Vec<SerialProbe> = candidates.iter().map(probe_serial).collect();
    match decide(serial, &probes, piv_yubikeys) {
        Pairing::Device(i) => Device::open(&candidates[i].path).map(Some),
        Pairing::NotFound => Err(super::Fido2Error::NoDevice.into()),
        Pairing::Touch(_) => Ok(None),
    }
}

/// The serial probe of the command-line tests' emulator, the only FIDO2
/// candidate: paired by [`decide`] as a YubiKey is, so that an emulator
/// started without a serial asks the selection touch (spec 0066 S3.11).
#[cfg(all(unix, feature = "test-fixture"))]
fn emulator_probe(path: &str) -> Result<SerialProbe> {
    let _turn = crate::runtime::turn::fixture_door()?;
    let mut ch = super::socket::SocketChannel::open(path)?;
    Ok(match super::hid::read_serial(&mut ch)? {
        Some(serial) => SerialProbe::Is(serial),
        None => SerialProbe::Unknown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use SerialProbe::{Is, Unknown};

    #[test]
    fn by_serial() {
        assert_eq!(decide(7, &[Is(5), Is(7), Unknown], 3), Pairing::Device(1));
    }

    #[test]
    fn a_different_serial_rules_out() {
        assert_eq!(decide(7, &[Is(5)], 1), Pairing::NotFound);
        assert_eq!(decide(7, &[Is(5), Unknown], 2), Pairing::Touch(vec![1]));
    }

    #[test]
    fn one_yubikey_on_each_side() {
        assert_eq!(decide(7, &[Unknown], 1), Pairing::Device(0));
        // Two PIV readers, one FIDO2 device: not necessarily the same key.
        assert_eq!(decide(7, &[Unknown], 2), Pairing::Touch(vec![0]));
    }

    #[test]
    fn etoken_by_usb_serial() {
        let serials = [Some("A 1".to_owned()), Some("B 2".to_owned())];
        assert_eq!(decide_by_usb_serial(Some("B 2"), &serials, 2), Some(1));
        assert_eq!(decide_by_usb_serial(Some("C 3"), &serials, 2), None);
        // Serial unknown: only the single device with a single eToken.
        assert_eq!(decide_by_usb_serial(Some("A 1"), &[None], 1), Some(0));
        assert_eq!(decide_by_usb_serial(Some("A 1"), &[None], 2), None);
        assert_eq!(decide_by_usb_serial(None, &[None, None], 1), None);
    }

    #[test]
    fn several_unknown() {
        assert_eq!(
            decide(7, &[Unknown, Unknown], 2),
            Pairing::Touch(vec![0, 1])
        );
    }
}
