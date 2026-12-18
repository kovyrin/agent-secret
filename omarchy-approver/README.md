# agent-secret-approver

The Omarchy approval dialog for `agent-secret`. It reads one approval request
as JSON on stdin, shows it in a floating Qt Quick window that follows the
Omarchy theme, and answers with `approved <request_id>` on stdout and exit
status 0, or exit status 1 for a denial, a close or an expiry.

```bash
scripts/test                       # build into build/ and run the tests offscreen
cp build/agent-secret-approver ../bin/
```

See [the Omarchy preview guide](../docs/omarchy.md) for keys and setup.
