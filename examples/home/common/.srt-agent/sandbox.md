# Sandbox
You run inside a macOS sandbox (srt-agent).
- Your home is a private agent home, not the user's: `~` means $HOME.
- Write temporary files only under $TMPDIR; the rest of /tmp is not writable.
  Files there unused for 3 days are deleted, and all of them at a restart.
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

## Python packages
- `toolpy`, if present, is Python with user-installed libraries (e.g.
  pypdfium2, pdfplumber, pandas, openpyxl, python-docx, matplotlib, pillow).
  `python3` may be a project venv without them; use `toolpy` when a script
  needs them.
- It has no pip; list packages with importlib.metadata. It is read-only: if a
  library is missing, ask the user to install it.
