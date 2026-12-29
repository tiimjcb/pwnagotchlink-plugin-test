> **Final migration release:** `0.1.1-test.2` lets existing TestFlight users update
> from the app before the move to the unified repository. After installing it and
> updating the iOS app to a build using the common repository, install
> [`v0.1.1-test.3`](https://github.com/tiimjcb/pwnagotchlink-plugin/releases/tag/v0.1.1-test.3)
> through the app. Two updates across the migration are expected.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/icon.webp">
    <img src="docs/icon-dark.webp" width="92" height="92" alt="PwnagotchLink">
  </picture>
</p>

<h1 align="center">PwnagotchLink</h1>

<p align="center">
  <strong>Your Pwnagotchi, live on your iPhone.</strong><br>
  Check its status, browse handshakes and change settings from the app.
</p>

<p align="center">
  <a href="https://github.com/tiimjcb/pwnagotchlink-plugin-test/releases/latest/download/pwnagotchlink.py"><strong>Download the plugin</strong></a><br>
  <sub><strong>TestFlight beta limited to 15 testers</strong> &nbsp; · &nbsp; iPhone &nbsp; · &nbsp; Pwnagotchi 2.9.5.8 or later</sub>
</p>

<p align="center">
  <a href="https://discord.gg/Y6KWAsBdeC"><img src="https://img.shields.io/badge/Join%20Discord-5865F2?style=for-the-badge&amp;logo=discord&amp;logoColor=white" alt="Join Discord"></a>
</p>

<p align="center">
  <img src="docs/dashboard.webp" width="28%" alt="Live dashboard with session and device metrics">
  &nbsp;
  <img src="docs/live-activity.webp" width="28%" alt="Live Activity on the iPhone Lock Screen">
  &nbsp;
  <img src="docs/config.webp" width="28%" alt="Pwnagotchi configuration editor">
</p>

<p align="center">
  <a href="#installation">Installation</a> &nbsp; · &nbsp;
  <a href="https://github.com/tiimjcb/pwnagotchlink-plugin-test/releases">Releases</a> &nbsp; · &nbsp;
  <a href="config.toml">Configuration</a> &nbsp; · &nbsp;
  <a href="#troubleshooting">Troubleshooting</a> &nbsp; · &nbsp;
  <a href="#support">Feedback</a> &nbsp; · &nbsp;
  <a href="LICENSE">MIT license</a>
</p>

> [!WARNING]
> **This is the TestFlight plugin.** It connects to the test server. If you use the App Store version of PwnagotchLink, install the [stable plugin](https://github.com/tiimjcb/pwnagotchlink-plugin).

## Installation

1. [Join our Discord server](https://discord.gg/Y6KWAsBdeC) to get the TestFlight invitation. Open it on your iPhone and install PwnagotchLink.
2. [Download the plugin](https://github.com/tiimjcb/pwnagotchlink-plugin-test/releases/latest/download/pwnagotchlink.py) and copy `pwnagotchlink.py` to your Pwnagotchi’s custom plugins directory. The first two version numbers must match your app. For example, app `0.1.0` works with plugin `0.1.0-test.1` or `0.1.1-test.1`. Choose a [previous release](https://github.com/tiimjcb/pwnagotchlink-plugin-test/releases) if needed.
3. Back up `/etc/pwnagotchi/config.toml`. Add or update this section in the existing file.

   ```toml
   [main.plugins.pwnagotchlink]
   enabled = true
   allow_pwnagotchlink_pairing = true
   local_mode = false
   ```

4. Restart Pwnagotchi. Open PwnagotchLink on your iPhone and add your device using its hostname or IP address.
5. **Disable pairing** in the app once connected. Alternatively, set `allow_pwnagotchlink_pairing = false` and restart Pwnagotchi.

A new pairing replaces the previous one. Keep the web interface on a trusted local network.

## Updating

Each test build has its own number. For example, `0.1.0-test.2` is newer than `0.1.0-test.1`.

If the app offers an update, follow the prompts. Early TestFlight builds may skip releases with a `-test.N` suffix. To update manually, replace only `pwnagotchlink.py` with the compatible download and restart Pwnagotchi. Keep your existing configuration and leave pairing disabled.

## Troubleshooting

- **Plugin missing?** Check the Pwnagotchi logs. The plugin stays inactive if it cannot verify the minimum version. Its Python environment needs Flask, Flask-WTF, tomlkit and cryptography. Scapy adds capture metadata. PiSugar is optional.
- **App won’t connect?** Check the hostname or IP address, the network connection and the version series above. For first-time setup, make sure pairing is enabled.

### Why are notifications and Live Activities unavailable?

Both features require **PwnagotchLink Premium**. **You won’t be charged** when you subscribe in the TestFlight app, even if you see a price. [Apple treats TestFlight purchases as tests](https://testflight.apple.com/). Your test subscription won’t carry over to the App Store version.

1. Open **Settings** in PwnagotchLink, tap the Premium banner and select **Subscribe**. Confirm the test purchase.
2. Finish setting up your Pwnagotchi in the app. If you already have Premium, check the dashboard for an unfinished setup.
3. Make sure you installed the test plugin and set `local_mode = false` in `config.toml`. Local mode prevents the plugin from contacting the test server.
4. For notifications, enable **Notifications** in the app and allow them in iOS. For a Live Activity, tap **Start Live Activity** on the dashboard.

See [config.toml](config.toml) for configuration options. Avoid editing the file while the app is saving changes. The plugin keeps five backups alongside it. Both the configuration and its backups contain credentials.

## Support

Email [contact@pwnagotch.link](mailto:contact@pwnagotch.link) with your TestFlight version and build number, plugin version including the test suffix, and Pwnagotchi version. Tell us what you did, what you expected and what happened. Remove credentials and personal information from screenshots or logs.

---

Built for [Pwnagotchi by jayofelony](https://github.com/jayofelony/pwnagotchi), based on the original project by evilsocket. [MIT license](LICENSE)
