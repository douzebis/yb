# SPDX-FileCopyrightText: 2026 Frederic Ruget <fred@atlant.is> (GitHub: @douzebis)
#
# SPDX-License-Identifier: MIT

# Build environment for KeePassYB, a KeePassXC with databases stored on a
# YubiKey (https://github.com/douzebis/keepassyb, branch keepassyb), with
# libyubiblob and the yb command from a yb commit with the C ABI 4 (until
# yb's v0.10.0 release).
#
# Everything comes from the nixpkgs that yb pins, so it works whatever the
# host's channel, and libyubiblob and KeePassXC share their libraries.
# To build against a local yb checkout instead: nix-shell --arg yb ../yb
{
  yb ? builtins.fetchTarball {
    url = "https://github.com/douzebis/yb/archive/f1a7229a60e1b7d325d79946172c69d8d5cae328.tar.gz";
    sha256 = "1iq61xa2gd9s7q1ax37fh3a71w3bn3lkjslhd0xsx8y3gfhyql8k";
  },
  pkgs ? (import yb { }).nixpkgs,
}:
let
  ybPackages = import yb { inherit pkgs; };
  inherit (ybPackages) libyubiblob;
  qt = pkgs.qt6;
in
pkgs.mkShell {
  nativeBuildInputs = with pkgs; [
    cmake
    ninja
    pkg-config
    asciidoctor
    qt.wrapQtAppsHook
    # The yb command, to set up the YubiKey and manage its store.
    ybPackages.yb
    # clang-format and git-clang-format, to format changed lines only
    # (KeePassXC's .clang-format).
    clang-tools
    # Backtraces of crashes.
    gdb
    # The tests on a headless machine (CI, a VM): a virtual X server, and a
    # clipboard tool for the CLI's clip test.
    xvfb-run
    xclip
  ];
  buildInputs = with pkgs; [
    qt.qtbase
    qt.qttools
    qt.qtsvg
    qt.qtwayland
    botan3
    zlib
    minizip
    pcsclite
    qrencode
    keyutils
    readline
    libusb1
    libyubiblob
    libx11
    libxi
    libxtst
    libxkbcommon
  ];

  # Let the unwrapped binary in build/ find Qt's platform plugins.
  shellHook = ''
    export QT_PLUGIN_PATH=${qt.qtbase}/${qt.qtbase.qtPluginPrefix}:${qt.qtwayland}/${qt.qtbase.qtPluginPrefix}:${qt.qtsvg}/${qt.qtbase.qtPluginPrefix}
  '';
}
