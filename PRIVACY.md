# Privacy

RADO has no account, no telemetry and no server of its own. Files are scanned on your PC and
are never uploaded.

It connects to other services only in these cases:

| When | Where | What is sent |
| --- | --- | --- |
| You ask for a VirusTotal check, with your own API key | virustotal.com | the SHA-256 hash of that file and your key |
| The background service updates its rules (on by default once installed; can be set to manual) | github.com | a download request |
| The same, if you add your own abuse.ch key | abuse.ch | a download request and your key |
| The same, if you add your own rule or hash list addresses | the addresses you give | a download request |

As with any download, those services see your IP address and apply their own privacy
policies. The installer may fetch Microsoft's WebView2 runtime if Windows does not have it.
