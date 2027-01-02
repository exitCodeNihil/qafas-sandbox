# Tests against a running install

- `escape.mjs`: adversarial escape probes through one sandbox.
  `node tests/escape.mjs <url> <admin_token> <native|vm|remote> <workspace> [host_id]`
- `acceptance.mjs`: end-to-end check of a fleet through its control plane.
  `node tests/acceptance.mjs <control_plane_url> <admin_token|admin_api_key> [--host <id>]... [--templates]`

Exit codes: 0 all passed, 1 a probe or check failed, 2 usage or setup error.
