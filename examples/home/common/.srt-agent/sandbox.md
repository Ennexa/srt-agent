# Sandbox
You run inside a macOS sandbox (srt-agent).
- Write temporary files only under $TMPDIR; /tmp is not writable.
- "Operation not permitted" means the sandbox blocked it. Report the path
  instead of working around it.
- Network access is limited to an allowlist. A blocked host shows up as
  "403 ... host is not on the allow list" from the proxy, or
  "sandbox proxy: <host>:<port>: 403 ..." for ssh. Stop and tell the user the
  exact host and port and why you need it. Do not try other hosts, mirrors,
  or direct connections to get around it. The user can allow it from a
  terminal outside the sandbox with:
      srt-agent project allow-host <host>:<port>
  It takes effect at your next launch, or right away if the user has live
  network changes on: retry once they tell you it was sent. You cannot run
  this command yourself: it only works outside the sandbox.
