# AGENTS.md — Guía de Ingeniería y Calidad de Código para baremcp

Directivas arquitectónicas, guardas de compilación y estándares de calidad obligatorios para cualquier agente o desarrollador que opere en **baremcp**.

## 1. Filosofía de Trabajo

1. **Zero-Chat & Máximo SNR:** Emitir código limpio, parches exactos y respuestas técnicas de alta densidad. Cero texto de relleno.
2. **Jerarquía Lazy de Implementación:**
   `Stdlib > Reusar módulos/helpers locales > API nativa > Dependencia actual > Código mínimo`
3. **Causa Raíz:** Corregir siempre el diseño de tipos o la función base. Prohibido parchar síntomas locales.
4. **Cero Dependencias Inútiles:** No añadir crates a `Cargo.toml` sin justificación crítica.
5. **Terminal Pura y Archivos Minimalistas:** Sin tools redundantes de gestión de archivos; todo se resuelve sobre una terminal sólida (`exec` + `list_hosts`). Cada archivo en `src/` tiene una sola responsabilidad clara y se expone vía `src/lib.rs`.

## 2. Mapa del Proyecto y Fronteras

```text
baremcp/
├── build.rs                # Guardas en compile-time sobre src/ (multilínea + whitespace)
├── Cargo.toml              # Lints estrictos (unsafe_code = forbid), MSRV 1.96 y release mínimo
├── deny.toml               # Políticas cargo-deny (RUSTSEC, licencias, 0 duplicados)
├── rust-toolchain.toml     # Toolchain fijado en sincronía con CI
├── nginx/                  # Plantilla mínima de proxy reverso passthrough
├── systemd/baremcp.service # Plantilla systemd user unit (fail-closed)
├── src/
│   ├── lib.rs              # Superficie pública reutilizable del crate
│   ├── main.rs             # CLI delgado (clap) -> stdio o Streamable HTTP fail-closed
│   ├── shell.rs            # Primitivos puros: validación SSH, socket 0700, quoting, lectura UTF-8 acotada
│   ├── executor.rs         # Ejecución local (bash -l -s) y remota (ssh ControlMaster) con process_group y deadline
│   ├── hosts.rs            # Descubrimiento validado de alias en ~/.ssh/config
│   ├── tools.rs            # Esquemas JSON estrictos y dispatch de herramientas MCP
│   ├── mcp.rs              # Manejador JSON-RPC 2.0 / MCP agnóstico de transporte
│   ├── oauth/
│   │   ├── mod.rs          # Reexportación pública de OAuth 2.1
│   │   ├── crypto.rs       # PKCE S256, constant_time_eq, base64url, redirect_uri, HTML escape
│   │   ├── state.rs        # Estado acotado en memoria con TTL y evicción (codes, csrf, clients, refresh)
│   │   └── handlers.rs     # Endpoints RFC 9728/8414/7591, /oauth/authorize (CSRF + owner_token), /oauth/token
│   └── transport/
│       ├── mod.rs          # Reexportación pública de transportes
│       ├── dispatch.rs     # Despacho JSON-RPC 2.0 compartido (single + batch acotado)
│       ├── session.rs      # SessionStore con TTL/evicción y validación de Origin
│       ├── stdio.rs        # Transporte stdio con lectura de línea acotada
│       └── http.rs         # Transporte Streamable HTTP (/mcp, /health, OAuth, auth)
└── tests/                  # Toda la suite de pruebas y contratos (100% offline)
```

### Reglas de frontera:
- `mcp.rs`, `tools.rs`, `executor.rs`, `hosts.rs` y `shell.rs` no dependen de `axum` ni de HTTP.
- `oauth/` y `transport/` solo adaptan HTTP/OAuth/stdio hacia `McpServer::handle_request`.
- `cargo test` debe ejecutarse 100% offline sin depender de hosts SSH externos.

## 3. Guardas Obligatorias en `build.rs`

`build.rs` inspecciona cada archivo `.rs` dentro de `src/` en tiempo de compilación (incluyendo análisis multilínea/normalizado) y falla el build si detecta:
- `.unwrap()` o `.expect(` en `src/`.
- `allow(dead_code)`, `allow(unused_imports)` o `allow(clippy::too_many_arguments)`.
- `unbounded_channel` o `static mut`.
- `#[cfg(test)]`, tests inline (`#[test]`, `#[tokio::test]`, `mod tests { ... }`) o archivos `*_test.rs` / `tests.rs` dentro de `src/`. Todas las pruebas viven en `tests/`.

## 4. Directivas de Rust Moderno (Edition 2024)

- **Primitivos nativos:** usar `std::sync::LazyLock` / `OnceLock`, `let-else`, cadenas `if let ... && ...`, `is_some_and`, `split_once`.
- **Cero `unsafe`:** `unsafe_code = "forbid"` en `Cargo.toml`.
- **Seguridad UTF-8 y memoria:** nunca indexar `&str[..n]` sin validar char boundary; acotar siempre stdout/stderr por `max_output_bytes` recortando secuencias UTF-8 incompletas.
- **Concurrencia limpia:** nunca retener locks (`RwLock`/`Mutex`) a través de `.await`; usar `process_group(0)`, `kill_on_drop(true)` y deadlines compartidos en todo subproceso.
- **Cero silenciado de linters:** corregir siempre la causa raíz en lugar de usar `#[allow(clippy::...)]`.

## 5. Verificación Obligatoria Pre-Commit

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

Commits atómicos en formato Conventional Commits (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`, `test(...)`, `ci(...)`).
