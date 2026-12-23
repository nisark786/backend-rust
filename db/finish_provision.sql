-- Run as the provisioning administrator after SQLx, also on migration failure.
REVOKE CREATE ON SCHEMA public FROM tracestack_auth_fn;
