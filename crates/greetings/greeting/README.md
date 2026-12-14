# greeting

Example hexagonal family; copy its shape for new features.

- `core/` (`greeting_core`): models, ports (traits) and the service. No axum, no I/O.
- `inbound/` (`greeting_inbound`): axum handlers that parse requests and call the service.
- `outbound/` (`greeting_outbound`): implementations of the core's ports.

Dependencies point inward: `inbound -> core <- outbound`. The composition
root (`services/gyre_service`) wires concrete outbound adapters into the
service and mounts the inbound router.
