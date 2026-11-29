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
├── build.rs                # Guardas en compile-time sobre src/
├── Cargo.toml              # Lints estrictos (unsafe_code = forbid) y perfil release mínimo
├── nginx/                  # Plantilla mínima de proxy reverso passthrough
├── systemd/baremcp.service # Plantilla systemd user unit
├── src/
│   ├── lib.rs              # Superficie pública reutilizable del crate
│   ├── main.rs             # CLI delgado (clap) -> stdio o Streamable HTTP
│   ├── shell.rs            # Primitivos puros: quoting, script stdin, lectura acotada
│   ├── executor.rs         # Ejecución local (bash -l -s) y remota (ssh) con timeout
│   ├── hosts.rs            # Descubrimiento de alias en ~/.ssh/config
│   ├── oauth.rs            # OAuth 2.1 (RFC 9728/8414/7591, PKCE S256) y auth helpers
│   ├── tools.rs            # Esquemas JSON y dispatch de herramientas MCP
│   ├── mcp.rs              # Manejador JSON-RPC 2.0 / MCP agnóstico de transporte
│   └── transport/
│       ├── mod.rs          # Reexportación de transportes
│       ├── stdio.rs        # Transporte stdio línea por línea
│       └── http.rs         # Transporte Streamable HTTP (/mcp, /health, OAuth, auth)
└── tests/                  # Toda la suite de pruebas (100% offline)
```

### Reglas de frontera:
- `mcp.rs`, `tools.rs`, `executor.rs`, `hosts.rs` y `shell.rs` no dependen de `axum` ni de HTTP.
- `oauth.rs` y `transport/` solo adaptan HTTP/OAuth/stdio hacia `McpServer::handle_request`.
- `cargo test` debe ejecutarse 100% offline sin depender de hosts SSH externos.

## 3. Guardas Obligatorias en `build.rs`

`build.rs` inspecciona cada archivo `.rs` dentro de `src/` en tiempo de compilación y falla el build si detecta:
- `.unwrap()` o `.expect(` en `src/`.
- `allow(dead_code)`, `allow(unused_imports)` o `allow(clippy::too_many_arguments)`.
- `unbounded_channel` o `static mut`.
- Tests inline (`#[test]`, `#[tokio::test]`, `mod tests { ... }`) o archivos `*_test.rs` / `tests.rs` dentro de `src/`. Todas las pruebas viven en `tests/`.

## 4. Directivas de Rust Moderno (Edition 2024)

- **Primitivos nativos:** usar `std::sync::LazyLock` / `OnceLock`, `let-else`, cadenas `if let ... && ...`, `is_some_and`, `split_once`.
- **Cero `unsafe`:** `unsafe_code = "forbid"` en `Cargo.toml`.
- **Seguridad UTF-8 y memoria:** nunca indexar `&str[..n]` sin validar char boundary; acotar siempre stdout/stderr por `max_output_bytes`.
- **Concurrencia limpia:** nunca retener locks (`RwLock`/`Mutex`) a través de `.await`; usar `kill_on_drop(true)` y timeouts explícitos en todo subproceso.
- **Cero silenciado de linters:** corregir siempre la causa raíz en lugar de usar `#[allow(clippy::...)]`.

## 5. Verificación Obligatoria Pre-Commit

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Commits atómicos en formato Conventional Commits (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`).
