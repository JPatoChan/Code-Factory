# Isolated execution environments

Reserved for sandbox definitions used to validate generated fixes. Planned requirements:
untrusted repository code never runs on the host; containers run non-root with no
credentials, read-only root filesystems, resource limits, and egress denied by default.
Nothing is implemented in Phase 1.
