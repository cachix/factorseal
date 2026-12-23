{ pkgs }:

# Exercise activation without a graphical session or a full GPUI build.
pkgs.runCommand "factorseal-desktop-probe" { } ''
  mkdir -p "$out/bin" "$out/share/applications" "$out/share/dbus-1/services"
  cat > "$out/bin/factorseal-desktop" <<'EOF'
  #!${pkgs.runtimeShell}
  printf '%s\n' "$FACTORSEAL_CLI_EXECUTABLE" "$FACTORSEAL_IDLE_SECONDS" "$FACTORSEAL_MAXIMUM_SECONDS" "$FACTORSEAL_SUDO_MODE" "$@"
  EOF
  chmod +x "$out/bin/factorseal-desktop"
  substitute ${../../packaging/linux/dev.factorseal.Desktop.desktop.in} \
    "$out/share/applications/dev.factorseal.Desktop.desktop" \
    --replace-fail "@DESKTOP_EXECUTABLE@" "$out/bin/factorseal-desktop"
  substitute ${../../packaging/linux/org.freedesktop.secrets.service.in} \
    "$out/share/dbus-1/services/org.freedesktop.secrets.service" \
    --replace-fail "@DESKTOP_EXECUTABLE@" "$out/bin/factorseal-desktop"
''
