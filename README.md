# PwnagotchLink

Connect your Pwnagotchi to PwnagotchLink (app releasing soon).

## Features

- Live status, system metrics and logs.
- Handshake browsing, downloads and GPS tagging.
- Configuration editing and remote power controls.
- Notifications and Live Activities with PwnagotchLink Premium.

## Installation

Pwnagotchi **2.9.5.8 or later** is required. If the running version is too old or cannot be verified, the plugin stays inactive and logs a warning.

1. Download `pwnagotchlink.py` from [the latest release](https://github.com/tiimjcb/pwnagotchlink-plugin-test/releases/latest) and copy it to your Pwnagotchi's custom plugins directory.
2. Add the following to `/etc/pwnagotchi/config.toml`:

   ```toml
   [main.plugins.pwnagotchlink]
   enabled = true
   allow_pwnagotchlink_pairing = true
   local_mode = false  # Set true to disable outgoing PwnagotchLink API requests
   ```

3. Restart Pwnagotchi, then add it in the iOS app using its hostname or IP address.
4. Disable pairing from the app once connected, or set `allow_pwnagotchlink_pairing = false` and restart Pwnagotchi.

Enable pairing only during setup: a new pairing replaces the previous one. Keep the Pwnagotchi web interface on a trusted local network.

The plugin runs in Pwnagotchi's Python environment and requires Flask, Flask-WTF, tomlkit and cryptography. Scapy adds capture metadata; PiSugar is optional.

## Configuration

See [config.toml](config.toml) for the available options. Add only the plugin settings to your existing file.

Changes are written only to `/etc/pwnagotchi/config.toml`. Avoid editing it with another tool during a save. The plugin keeps the previous five versions alongside the file, starting with `config.toml.pwnagotchlink.bak` (newest) through `.bak.4` (oldest). These backups contain credentials. Keep a separate backup before editing sensitive settings.

Sensitive changes require an app that lists the affected settings for confirmation. Older clients can still save ordinary changes.

| Option | Default | Description |
| --- | --- | --- |
| `enabled` | `true` | Enable the plugin. |
| `allow_pwnagotchlink_pairing` | `false` | Allow the app to pair. Enable temporarily during setup. |
| `local_mode` | `false` | Disable outgoing PwnagotchLink API requests. Local features remain available. |
| `handshakes_dir` | automatic | Override the capture directory from `bettercap.handshakes`. |

## Support

Contact [contact@pwnagotch.link](mailto:contact@pwnagotch.link). Include your app, plugin and Pwnagotchi versions, plus the steps to reproduce the issue.

## Credits

Built for [Pwnagotchi by jayofelony](https://github.com/jayofelony/pwnagotchi), based on the original project by evilsocket.

## License

[MIT](LICENSE)
