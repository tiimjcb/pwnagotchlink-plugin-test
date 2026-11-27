# PwnagotchLink plugin

Pwnagotchi plugin for the PwnagotchLink companion iOS app. Provides an authenticated local HTTP API, live updates over SSE, handshake synchronization, and GPS metadata.

Current plugin version: **1.0.0**.

## Installation

1. Copy `pwnagotchlink.py` into the custom plugins directory configured by Pwnagotchi.
2. Add the options from `config.toml` to `/etc/pwnagotchi/config.toml`.
3. Restart Pwnagotchi.

The plugin runs inside Pwnagotchi and uses its Python environment. Required libraries include Flask and tomlkit; encrypted configuration and enrollment use cryptography. Scapy provides additional capture metadata. PiSugar integration is optional.

## Pairing

Enable `main.plugins.pwnagotchlink.allow_pwnagotchlink_pairing` temporarily, restart Pwnagotchi, then pair from the app. Disable pairing after setup. Pairing can replace an existing paired client, so enable it only when needed.

The app uses signed requests after pairing. Do not expose the Pwnagotchi web interface directly to the Internet.

## Configuration

See `config.toml` for the available plugin options. The handshake directory follows `bettercap.handshakes` unless explicitly overridden. Set `local_mode = true` to disable outgoing PwnagotchLink API requests while keeping local features available.

## Releases and compatibility

Use a published release for installation. Changes on `main` may precede the next release. Release notes describe tested Pwnagotchi versions and known limitations; automated tests alone do not establish compatibility with a physical device.

## License

MIT. See `LICENSE`.

### Live Activity après redémarrage

Le restart n’est plus intercepté et ne dépend d’aucune requête backend. À la reprise, le plugin envoie son nouvel identifiant d’instance via `/live-activity/resume`. Si une Live Activity existait, l’API affiche « {name} just restarted » et remplace temporairement le compteur par une icône de restart. Le prochain heartbeat périodique ou une nouvelle capture retire ce message.

Une réponse `resume_handled: true` supprime le heartbeat immédiat de reprise ; la boucle périodique continue normalement. Les anciens backends gardent le heartbeat initial. Déployer d’abord l’API avec les migrations jusqu’à 007, puis le plugin et l’app.
