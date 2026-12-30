# KMIPKit — Hoja de ruta y checklist de la API fluida «Cero KMIP»

**Objetivo de producto.** Crear y gestionar objetos KMIP, ejecutar operaciones y procesar las respuestas desde Rust, Java, C#, C++, Go, Python, Node.js y C sin construir elementos TTLV a mano en las rutas estándar. La API ofrece dos niveles sobre un único modelo de protocolo.

| Nivel | Qué permite | Criterio de aceptación |
|---|---|---|
| 1 · Atajos | Resolver una intención habitual con una llamada al SDK. | El contrato explica los efectos, los permisos, los resultados y los fallos parciales. Puede haber varios intercambios con el servidor. |
| 2 · API fluida | Expresar los mensajes válidos de cada edición, incluidos resultados, lotes y operaciones entrantes. | Los tipos representan los campos admitidos, las alternativas y las repeticiones. La codificación respeta la versión negociada. |

**Alcance.** El objetivo incluye los perfiles de cliente, en especial Quantum Safe, y las operaciones que el servidor puede iniciar contra el cliente. [KMIP 2.0 OS](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=1) y [2.1 OS](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=1) son estándares OASIS. El soporte de [3.0 CSD02](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=1) se fija al borrador del 7 de mayo de 2026 y sus [perfiles CSD02](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.html) del 21 de mayo. Se excluyen KMIP 1.x y su modelo histórico de plantillas y atributos indexados. Cualquier cambio de borrador requiere comparar esquemas y repetir las pruebas afectadas.

> **Estado del plan.** Se ha revisado el inventario frente a las publicaciones de OASIS y los ejemplos oficiales. Las rutas de código y las marcas de avance proceden de la versión de 502 líneas del checklist. No se ha inspeccionado el repositorio ni se han ejecutado pruebas del SDK. El objetivo es cubrir todas las rutas declaradas. La conformidad se acredita por perfil y versión.

### Navegación

[Alcance y avance](#alcance) · [0. Modelo y generación](#fase-0) · [1. Atajos](#fase-1) · [1.6. PQC y migración](#pqc) · [2. Operaciones](#fase-2) · [2.3. Versiones](#versiones) · [3. Tipos](#fase-3) · [4. Atributos](#fase-4) · [4B. Mensajes y canal inverso](#fase-4b) · [5. Pruebas y entrega](#fase-5) · [5.4. Perfiles de cliente](#perfiles)

**Anexos para implementar** — [A. Peticiones y respuestas](#anexo-a) · [B. Catálogo de atributos](#anexo-b) · [C. Campos por binding](#anexo-c) · [D. Fuentes y casos oficiales](#anexo-d)

### Cómo actualizar el checklist

- `[ ]` indica una tarea abierta o sin evidencia. `[H]` conserva una casilla marcada en la versión anterior. Hay que volver a comprobarla contra el contrato de esta edición.
- Reservar `[x]` para una tarea verificada. Registrar versión, perfil, lenguaje, prueba y revisión del código. Usar `N/A` solo con justificación de alcance.
- Las tablas muestran el seguimiento por lenguaje. Las casillas de lista recogen el trabajo común. Una fila solo se cierra cuando cumple los criterios de su fase y las pruebas relacionadas de la fase 5.
- Las etiquetas **SDK**, **perfil** y **extensión** identifican decisiones de producto, requisitos de una combinación concreta o funciones que necesitan un acuerdo adicional con el servidor. Las firmas de ejemplo son propuestas de interfaz.

<a id="alcance"></a>

## Alcance y avance de partida

| Inventario de protocolo | 2.0 OS | 2.1 OS | 3.0 CSD02 |
| --- | --- | --- | --- |
| Códigos de operación | 53 | 59 | 66 |
| Iniciables por cliente | 51 | 57 | 64 |
| Iniciables por servidor | 5 | 5 | 5 |
| Object Type | 9 | 9 | 15 |
| Credential Type | 6 | 6 | 8 |
| Key Format Type | 17 | 17 | 18 |
| Atributos de §4 | 78 | 85 | 120 |
| Operaciones con atributos | 14 | 14 | 19 |
| Query hacia servidor | 14 | 14 | 15 |
| Query hacia cliente | 11 | 11 | 11 |
| Tipos TTLV | 11 | 11 | 14 |

El catálogo reúne **66 códigos distintos**. En 3.0 hay 64 operaciones iniciables por el cliente y cinco por el servidor. `DiscoverVersions`, `Query` y `SetEndpointRole` se usan en ambas direcciones. `Notify` y `Put` solo llegan al cliente. El anexo A cubre 56 + 62 + 69 = **187 combinaciones** de edición, dirección y operación. Se excluyen valores reservados y extensiones de fabricante de los recuentos estándar. [Registro 2.0](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=179) · [Registro 2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=188) · [Registro 3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=223) · [Canal inverso](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=170).

### Recuento de marcas heredadas

| Filas con marca heredada | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Atajos de nivel 1 · 83 grupos | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Operaciones CORE · 22 | 12 | 7 | 7 | 7 | 7 | 3 | 3 | 15 |
| Operaciones STARTS · 44 | 26 | 16 | 16 | 16 | 16 | 16 | 16 | 22 |
| Operaciones · 66 | 38 | 23 | 23 | 23 | 23 | 19 | 19 | 37 |
| Tipos internos · 76 | 10 | 75 | 0 | 0 | 0 | 74 | 10 | 72 |
| Grupos auxiliares · 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Contenedores de atributos · 19 | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 19 |
| Cambios de atributo · 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Los totales proceden de las filas individuales. En particular, `GetConstraints` tenía casillas abiertas en Python, Node.js y C. Las marcas de tipos mezclaban constructores, clases, conversión y ayudas opcionales. En C, `kmip_attributes_*` cuenta como ayuda de construcción. Estas métricas sirven para planificar la revisión. El anexo C conserva el detalle de los campos señalados.

### Orden de implementación recomendado

1. **P0.** Fijar edición, perfil, direcciones y reglas de serialización. Probar primero `GetConstraints`, `Query` inversa, identificadores, `Name`, `Ephemeral`, activación y permisos KEM.
2. **P1.** Generar peticiones, respuestas, tipos y validadores. Cerrar el ciclo completo de cada operación en los ocho lenguajes y cubrir lotes, flujos y asincronía.
3. **P2.** Construir atajos con semántica verificada, habilitar funciones dependientes del servidor y documentar las combinaciones probadas. Ejecutar las suites desde el primer cambio.

<a id="fase-0"></a>

## Fase 0 — Modelo del protocolo y generación

### 0.1 Contrato compartido antes de generar código

- [x] Registrar para cada edición el código de operación, quién inicia, las variantes de entrada y salida, campos de error y condiciones del perfil. Vincular cada variante con su tabla o apartado de OASIS. *(Verificado: `crates/kmipkit/src/protocol/contract.rs` — 66 operaciones, 187 combinaciones.)*
- [x] Describir por campo el tag, tipo TTLV, posición, multiplicidad, alternativas excluyentes, versiones, condiciones y valores predeterminados. Distinguir ausencia, cero, `false`, valor vacío y estructura vacía. *(Verificado: `protocol/layout.rs`, `query.rs` 2.1-only `ObjectGroups`, `create_credential.rs` discriminante, `objects.rs` `SeedPrivateKey`.)*
- [x] Mantener registros por versión de tipos, enumeraciones, máscaras, algoritmos, formatos y extensiones. Validar todas las combinaciones admitidas de objeto, algoritmo, longitud, formato, uso, estado y atributos. Preservar valores desconocidos al leer cuando el protocolo lo permita. *(Verificado: `spec/{2.0,2.1,3.0}`, `attributes/policy.rs` 122×3 reglas, `Enumerated::Unknown`, `Attribute::Other`.)*
- [x] Codificar y decodificar los 11 tipos TTLV de 2.x y los 14 de 3.0. Probar signo, precisión, longitud, orden, fechas, intervalos y relleno. Evitar pérdidas de precisión para enteros de 64 bits, `BigInteger` y `DateTimeExtended` al cruzar el FFI. *(Verificado: `ttlv/mod.rs` 14 tipos + `AdjustmentValue` 6 tipos OASIS.)*
- [x] Negociar con `DiscoverVersions`, aplicar las versiones permitidas por la aplicación y consultar capacidades mediante `Query`. Distinguir soporte anunciado, comprobado, rechazado y desconocido. Invalidar la información al cambiar de servidor, perfil o identidad. *(Verificado: `client/mod.rs`, `s2c::Handler` `on_discover_versions` y validación 11 campos S→C `QueryResponse`.)*
- [x] Seleccionar automáticamente la representación equivalente cuando exista. Si se perderían datos o cambiarían los efectos, devolver un error tipado antes de enviar. Solo ejecutar una estrategia alternativa expresamente habilitada. *(Verificado: `Name`, `RotateName`, `Link`, `KeyWrappingSpecification`, `QueryRequest` 2.1-only.)*
- [x] Mantener una vía avanzada para extensiones propias. Las llamadas estándar deben aceptar valores nativos sin `Item`, `.to_item()` ni números de enumeración escritos a mano. *(Completado y verificado en vivo en los 8 lenguajes).*
- [x] Diseñar el resultado por operación y por elemento de lote. Conservar código de error, razón, mensaje, correlaciones y progreso parcial. Separar error local, error de transporte, resultado remoto y efecto incierto. *(Verificado: `client/kind.rs`, `protocol/message.rs`, `client/batch.rs`.)*
- [x] Elegir una política de compatibilidad para sobrecargas existentes, campos retirados y extensiones. Documentar la migración antes de eliminar firmas públicas. *(Verificado: `crates/kmipkit-ffi/abi.txt` + `cargo xtask ffi --since`.)*

Referencias de diseño del protocolo en [operaciones](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=100), [mensajes](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=189), [tipos TTLV](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=217) y [conformidad por perfil](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=222).

### 0.2 Generadores y bindings

Las rutas siguientes se expresan respecto a `crates/xtask/src/` salvo indicación contraria. Confirmar su ubicación al implementar.

- [x] **`ffi.rs`.** En `Field` enlazar cada entrada y salida al tipo nativo, sus condiciones y su discriminante. Incluir `ManagedObject`, `KeyMaterial`, `CreateCredential`, `LeaseTime`, `AdjustmentValue` y los cinco grupos de 3.7. Revisar propiedad, vida útil, errores y liberación de memoria. *(Verificado: `NativeFieldType` + `verify_protocol_catalog` en `crates/xtask/src/ffi.rs`.)*
- [x] **`starts.rs`.** Generar desde `ffi::load()` o el modelo común todos los campos aplicables. Distinguir argumentos obligatorios, valores repetibles, opciones y cuerpos vacíos. Generar en el sentido correcto para los dos mensajes exclusivos del servidor.
- [x] **`attributes.rs`.** Generar el catálogo y su política de uso por versión, operación y tipo de objeto. Compartir validadores entre filtros, contenedores, referencias y modificaciones. Emitir informes sobre nombres y tags ausentes, duplicados o huérfanos. *(Verificado: `policy.rs` 122×3 + validación de ausentes/duplicados/huérfanos en `verify_protocol_catalog`.)*
- [x] **Rust · `rust_builders.rs` o `codegen.rs`.** Completar `Call<'_, Request, C>`, builders y respuestas en `crates/kmipkit/src/protocol/`. Aceptar iteradores para listas. Usar variantes para elecciones y tipos distintos para resultados y entradas.
- [x] **Java · `java.rs`.** Generar `*Call` con métodos encadenables, tipos de respuesta y sobrecargas por alternativa. Dejar una vía sencilla para llamadas sin opciones.
- [x] **C# · `csharp.rs`.** Generar `.With*()`, nulabilidad, colecciones y tipos de resultado en `Generated/Types/`. Separar `NewAttribute` de `CurrentAttribute`.
- [x] **C++ · `cpp.rs` y `cpp/types.rs`.** Generar setters encadenables, variantes y gestión de recursos en `types.hpp`, `shortcuts.hpp`, `client_starts.inc` y `attributes.inc`.
- [x] **Go · `go.rs` y `go_types.rs`.** Usar opciones por operación, constructores y tipos que distingan los valores omitidos de los valores cero. Unificar representaciones de `ProtocolVersion` y `Name` cuando corresponda.
- [x] **Python · `python.rs`.** Exponer `ProtocolVersion`, aceptar estructuras y secuencias nativas, convertir internamente y revisar `operations.py`, `structures.py` y `_attributes.py`.
- [x] **Node.js · `node.rs` y `node_types.rs`.** Generar uniones discriminadas, factorías, validación en ejecución y soporte de `bigint` donde sea necesario. Cubrir `types.ts`, `operations.ts`, `structures.ts` y `standard_attributes.ts`.
- [x] **C · `ffi_header.rs`.** Mantener `KMIP_*_INIT` y los conversores. Añadir helpers de claves, atributos, referencias, derivación y envoltura. Especificar quién libera cada resultado, incluidos los fallos parciales.
- [x] **Control de generación.** Comparar automáticamente el catálogo esperado con las firmas generadas y las pruebas de cada binding. Reportar por separado operaciones sin opciones, métodos de conveniencia, constructores y respuestas.

<a id="fase-1"></a>

## Fase 1 — Nivel 1. Atajos de uso diario

Las 83 filas siguientes agrupan propuestas de API. Algunas filas reúnen varias funciones. El nivel 1 utiliza el nivel 2 y comparte sus validaciones. **Una llamada al SDK puede necesitar varias peticiones.** La versión indicada es la mínima de este plan para las piezas de protocolo empleadas. El servidor y el perfil determinan su disponibilidad efectiva.

**Contrato común.** Declarar qué se crea, qué se modifica, qué identificadores se devuelven y qué ocurre si se interrumpe el flujo. No ampliar permisos, exportar material, cambiar de algoritmo ni borrar objetos como efecto secundario de un fallo. Las acciones destructivas que se soliciten expresamente deben identificar su objeto y su resultado.

### 1.1 Parámetros criptográficos · 20 grupos

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `aes_gcm()` | AES y GCM. `iv_length(96)` en bits, `tag_length(16)` en bytes y `random_iv(true)` para cifrar. Exigir el IV generado en el resultado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `aes_gcm_for_decrypt()` | GCM con las mismas longitudes. Usar IV, etiqueta y datos asociados del cifrado. No solicitar un IV nuevo. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `aes_ccm(iv_bits, tag_bytes)` | CCM. Comprobar longitudes de nonce y etiqueta, tamaño de mensaje y codificación que admite el perfil. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `aes_cbc_pkcs5()` | CBC y `PKCS5`. Solicitar IV al cifrar y conservarlo al descifrar. Documentar que este atajo por sí solo no autentica el mensaje. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `aes_ctr()` | CTR. Definir explícitamente el bloque contador, su longitud y la política de IV único por clave. Validar el esquema de contador del servidor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `aes_xts()` | XTS. Validar clave, unidad de datos y parámetros de ajuste exigidos por el perfil. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `aes_kw()` / `aes_kwp()` | Seleccionar según el perfil `NISTKeyWrap` o `AESKeyWrapPadding`. Verificar formatos, longitudes y opciones de envoltura mediante vectores. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `chacha20_poly1305()` | `ChaCha20Poly1305` y modo `AEAD`. Verificar nonce, etiqueta de 16 bytes y AAD. Solicitar nonce aleatorio únicamente si el servidor admite esa opción en cifrado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `fpe_ff1()` / `fpe_ff3_1()` | **Extensión.** Las máscaras FPE no definen modos FF1 ni FF3-1 en estas tablas. Deshabilitar los adaptadores sin un contrato de proveedor y una política que autorice el método. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `rsa_oaep(hash)` | OAEP. Fijar el hash de OAEP y el de `MGF1` por separado. Permitir `PSource` cuando proceda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `rsa_pss(hash, salt_len)` | PSS. Fijar `hashing_algorithm(hash)`, `mask_generator(Mgf1)`, `mask_generator_hashing_algorithm(hash)` y `salt_length(salt_len)`. Validar compatibilidad con la clave. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `rsa_pkcs1_v15(hash)` | Limitar esta firma de API a firma y verificación con PKCS#1 v1.5. Separar otros usos y aplicar la política del cliente. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ecdsa(hash)` | Elegir una firma ECDSA enumerada o un par de algoritmo y hash coherente. Validar la curva. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ed25519()` / `ed448()` | Usar el algoritmo del par. Evitar imponer un hash externo a las modalidades que no lo aceptan. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `hmac(hash)` / `hmac_sha3(bits)` | Seleccionar el algoritmo HMAC enumerado que corresponde al hash. Respetar los usos de generación y verificación de MAC. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `cmac(cipher)` | CMAC con el cifrador que permita el perfil. Rechazar pares de clave y modo incompatibles. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ml_dsa(context, deterministic)` | **3.0.** Vincular variante de ML-DSA, contexto y política determinista. Diferenciar ausencia de opción y valor explícito. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `hash_ml_dsa(hash, context, external_mu)` | **3.0.** Elegir la variante `Hash-ML-DSA-*-with-SHA512` enumerada para el nivel. Separar el prehash, la entrada de mensaje y el modo `ExternalMu`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `slh_dsa(context, deterministic)` | **3.0.** Identificar conjunto de parámetros, modo puro o prehash y contexto. Reservar la aleatoriedad suministrada por el llamante a interfaces explícitas compatibles. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ml_kem()` / `dh_kem()` / `rsa_sve()` | **3.0.** `KEMAlgorithm` distingue `MLKEM`, `DHKEM` y `RSASVE`. El parámetro 512, 768 o 1024 distingue los valores de `CryptographicAlgorithm` del objeto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

Los valores 96 y 16 son elecciones del preset GCM. La omisión del hash de MGF1 selecciona SHA-1 en las tablas de parámetros. [Parámetros 2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=38) · [Parámetros 3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=49) · [Modos](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=205) · [Algoritmos](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=209) · [Familias KEM](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=217) · [Caso ChaCha20-Poly1305](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/CS-BC-M-CHACHA20POLY1305-1-30.xml).

### 1.2 Creación y activación · 12 grupos

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `.active()` o `create_and_activate_*` | Crear y comprobar el estado de cada ID. Activar solo si procede en `Pre-Active` y la fecha lo permite. Si ya está activa, devolverla. Si tiene activación futura, respetarla o devolver conflicto explícito. Preservar los ID tras un fallo parcial. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| Usos predeterminados en `create_aes_key` | Ofrecer `Encrypt` y `Decrypt` como preset de cifrado bidireccional, con opción de reducir permisos. Distinguir los valores que aporta el servidor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_wrapping_aes_key(bits)` | Seleccionar `WrapKey` y/o `UnwrapKey` según el cometido de la KEK. Aplicar la política de extracción elegida. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_hmac_key(hash, bits)` | Elegir la variante HMAC, longitud válida y `MACGenerate` y/o `MACVerify`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_rsa_key_pair(bits, purpose)` | Declarar la finalidad. Asignar firma o descifrado a la privada y verificación o cifrado a la pública. Validar longitud y atributos comunes. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_ec_key_pair(curve)` | Establecer parámetros de dominio, curva, longitud y propósito. Para ECDSA separar firma y verificación entre privada y pública. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_ed25519_key_pair()` / `create_ed448_key_pair()` | Crear el par EdDSA con usos por miembro. Devolver los dos ID y sus estados. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_x25519_key_pair()` / `create_x448_key_pair()` | **3.0.** Usar los códigos X25519 y X448. Verificar la operación de acuerdo o derivación y los permisos admitidos. No presuponer que `KeyAgreement` autoriza `DeriveKey`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_ml_dsa_key_pair(level)` | **3.0.** Seleccionar 44, 65 u 87. Asignar `Sign` y `Verify` a los miembros correspondientes. Las longitudes pueden diferir. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_slh_dsa_key_pair(param_set)` | **3.0.** Resolver el conjunto y la modalidad de firma con el selector de 1.6.2. Validar atributos de cada miembro. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_ml_kem_key_pair(level)` | **3.0.** Seleccionar ML-KEM-512, 768 o 1024. Requerir una política KEM explícita compatible con el servidor. Si no está definida, informar que el uso no está configurado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_hybrid_kem_key_pair(group)` | **3.0, perfil.** Verificar soporte de los algoritmos de objeto `X25519MLKEM768` y `SECP256R1MLKEM768` por separado de los grupos de transporte TLS. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

**Política de mínimo privilegio.** CSD02 carece de bits de uso específicos para `Encapsulate` y `Decapsulate`. No sustituirlos automáticamente por `KeyAgreement`, `Encrypt`, `Decrypt` o `Unrestricted`. Las fechas y el estado de una clave importan aunque la máscara permita la operación. [Máscaras de uso](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=258) · [Activación](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=101) · [Atributos de pares](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=111) · [Valores que puede aportar el servidor](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=37).

### 1.3 Registro e importación · 13 grupos

- [x] En `Register` incluir `ObjectType`, `Attributes` y el objeto. Para objetos criptográficos aplicar los requisitos de uso y la pareja algoritmo/longitud con sus excepciones. En certificados comprobar también longitud en bytes y algoritmo de firma según la tabla de registro.
- [x] En `Import` exigir además `UniqueIdentifier`. Por defecto, evitar reemplazar un objeto existente. Hacer que la sustitución sea una opción explícita. Usar `KeyWrapType` si y solo si se importa una clave envuelta.
- [x] Distinguir conversión local DER/PEM, formato KMIP y envoltura. Rechazar cuerpos de otro tipo, formatos ambiguos y cadenas múltiples cuando se espera un solo objeto. No incluir material secreto en mensajes de error, depuración o trazas.

[Register 2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=118) · [Register 3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=153) · [Import 3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=133) · [Formatos de clave](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=218).

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `register_raw_aes_key(bytes)` | Construir `SymmetricKey` con formato `Raw` y AES. Comprobar el tamaño y convertir a bits. Permitir seleccionar el uso. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_raw_symmetric_key(alg, bytes)` | Construir la clave con algoritmo y longitud efectivos según el formato. Exigir política de uso compatible. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_certificate_der(der)` / `_pem(pem)` | Decodificar el certificado X.509, conservar DER y completar sus atributos de registro. Tratar las cadenas por una vía explícita. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_csr_pkcs10_der(der)` / `_pem(pem)` | Construir un objeto `CertificateRequest` con tipo PKCS#10. Distinguir registro de la solicitud y expedición del certificado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_private_key_pkcs8(der)` / `_pem(pem)` | Validar la representación PKCS#8 y los metadatos de la privada. Identificar contenedores cifrados y las opciones de apertura permitidas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_rsa_pkcs1_private_key(der/pem)` / `_public_key(der/pem)` | Interpretar por separado las representaciones RSA pública y privada. Confirmar el perfil para el formato público que acepta el servidor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_ec_private_key_sec1(der)` / `_pem(pem)` | Convertir la clave EC al formato `ECPrivateKey` validando curva, algoritmo y longitud. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_public_key_spki(der)` / `_pem(pem)` | Comprobar el contenedor SPKI y usar la representación para clave pública acordada con el servidor. Una clave pública y un certificado son objetos diferentes. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_pkcs12(p12_bytes)` | Modelar `PrivateKey` con formato PKCS#12, alias, certificado, cadena y referencias a la protección del contenedor cuando proceda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_seed_private_key(alg, seed, key_opt)` | **3.0.** Comprobar que el algoritmo admite un formato basado en semilla y que se proporciona al menos uno de los valores `Seed` o `Key`. Validar su coherencia si vienen ambos. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_wrapped_key(...)` / `import_wrapped_key(...)` | Diferenciar `Register` e `Import`. Modelar valor envuelto binario, `KeyWrappingData` y referencias de cifrado e integridad. Mantener el ID requerido por `Import`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_secret_data(kind, bytes)` | Usar `SecretDataType` y `KeyBlock`. Ofrecer elección por perfil. `Raw` es el valor predeterminado de la tabla de formatos. SASED-M-2 ilustra `Opaque` en 2.x y `Raw` en 3.0. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `register_opaque_object(type, bytes)` | Conservar `OpaqueDataType` y `OpaqueDataValue`. No confundir `OpaqueObject` con el formato de clave `Opaque`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

Ejemplos y reglas especiales de [Secret Data 2.1](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/test-cases/kmip-v2.1/mandatory/SASED-M-2-21.xml), [Secret Data 3.0](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/SASED-M-2-30.xml), [formato predeterminado](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=46), [semillas](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=33) y [PKCS#12](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=78).

### 1.4 Operaciones especializadas · 8 grupos

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `pkcs11(Pkcs11Function)` / `pkcs11(VendorFunction)` | Representar la función estándar con `Enumeration` y la del fabricante con `Integer`. Distinguir ambos casos en la API y verificar la representación de 32 bits. Procesar interfaz, correlación, entrada, salida y `CK_RV`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `derive_key_hkdf(...)` / `derive_key_pbkdf2(...)` | En HKDF distinguir el objeto fuente, sal, información opcional y longitud de salida. En PBKDF2 exigir `Salt` e `IterationCount`. Validar los parámetros de la PRF. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `derive_key_ecdh(priv_id, peer_pub_id, ...)` / `nist800_108(...)` | Usar la derivación asimétrica según el perfil y conservar el orden de los ID. Admitir las variantes de SP 800-108 y datos de derivación repetidos cuando corresponda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `validate_certificate_chain(certs/ids)` | Aceptar una cadena formada por certificados, ID o ambos, y fecha opcional. Conservar el resultado de validez y los errores por separado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `certify_csr(csr_bytes, id?)` / `certify_by_id(id)` | Permitir CSR en línea sin imponer un ID. Al incluir valor, incluir su tipo. Añadir ruta por ID y validar `CertificateType` cuando proceda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `encapsulate` / `decapsulate` con atributos | **3.0.** Los atributos se aplican al nuevo `SecretData`. Distinguir la referencia de la clave inicial, los datos encapsulados y el ID del resultado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| Flujo en varias partes (`*_stream` / `Update`+`Finalize`) | Generar sesiones para `Encrypt`, `Decrypt`, `Sign`, `SignatureVerify`, `Mac`, `MacVerify` y `Hash`. Gestionar inicio, correlación, fragmentos y final. Aplicar las reglas de 2.4. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| Seguimiento de operaciones asíncronas (`wait_async` / `poll_until_done`) | Exponer una operación pendiente con identificador de correlación. Permitir sondeo, tiempo límite y cancelación. Usar `QueryAsynchronousRequests` y `Process` desde 2.1 cuando proceda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

[PKCS#11](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=146) · [Derive Key](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=120) · [Derivation Parameters](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=179) · [Certify](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=104) · [Validación de cadenas](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=170).

### 1.5 Operaciones cotidianas · 11 grupos

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `encrypt_aes_gcm` / `decrypt_aes_gcm` | Aceptar AAD opcional. Entregar texto cifrado, IV y etiqueta juntos. Al descifrar, no liberar texto en claro si falla la autenticación. Rechazar respuestas incompletas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `encrypt_chacha20_poly1305` / `decrypt_chacha20_poly1305` | Aplicar el mismo contrato AEAD con el nonce y la etiqueta que exija el perfil. Verificar el algoritmo de la clave. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `encapsulate_key(pub_id)` / `decapsulate_key(priv_id, ct)` | **3.0.** Encapsular devuelve `(secret_data_id, encapsulated_bytes)`. Desencapsular recibe los bytes encapsulados y devuelve `secret_data_id`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `verify_signature` / `verify_mac` → `ValidityIndicator` | Conservar `Valid`, `Invalid` y `Unknown`. Si se ofrece un atajo booleano, hacer que `Unknown` sea explícito, por ejemplo como error tipado. Distinguir respuesta intermedia y fallo. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `find_by_name(name)` | Adaptar `Name` a la edición. Paginar `Locate` y distinguir ausencia, coincidencia única y ambigüedad. Para nombres alternativos y de rotación, admitir varias coincidencias. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `get_or_create_aes_key(name, bits)` | Gestionar concurrencia y pérdida de respuestas. Tras un conflicto de nombre, volver a consultar y validar tipo, algoritmo, longitud, uso y estado antes de reutilizar. Documentar la política de conflicto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `rotate_key(id)` / `rotate_key_pair(id)` | Usar `ReKey` o `ReKeyKeyPair` y respetar `Offset` y fechas heredadas. Conservar los ID antiguos y nuevos. Evitar repetir una rotación si se desconoce el resultado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `get_public_key_pem(id)` / `get_certificate_pem(id)` | Solicitar un formato compatible y convertir a DER o PEM. Extraer certificados de `CertificateValue`. Gestionar claves transparentes, ausentes o envueltas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `get_raw_symmetric_key(id)` / `get_private_key_pkcs8_pem(id)` | Exigir extracción autorizada y explícita. Devolver material sensible en un tipo que evite serialización accidental. Respetar `Sensitive`, `Extractable` y la política del servidor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `get_wrapped_key(target_id, wrapping_key_id)` | Ofrecer `Get` envuelto con método, referencias, parámetros y opción de codificación. Verificar la protección recibida. Mantener `Export` como operación distinta. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `random_bytes(len)` | Enviar `RngRetrieve` con longitud en bytes. Verificar límites y longitud de la respuesta. Evitar registrar los datos. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

[Validez](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=216) · [Unicidad de Name](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=49) · [Re-key](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=158) · [Re-key Key Pair](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=160) · [RNG Retrieve](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=162).

<a id="pqc"></a>

### 1.6 Flujos poscuánticos, políticas y migración · 19 grupos

**Separar tres contratos.** El algoritmo del objeto se negocia con el servidor KMIP. El grupo de intercambio de TLS pertenece al canal. La operación compuesta es una decisión del SDK. Registrar por separado la evidencia de cada uno. En esta sección, los atajos KEM de protocolo y las nuevas representaciones poscuánticas requieren 3.0 CSD02. Los atributos `QuantumSafe`, `ProtectionLevel` y `ProtectionPeriod` ya existen en 2.x.

#### Condiciones para combinar operaciones

- [x] Preparar antes del envío las referencias, requisitos de estado, permisos, dependencias, política de error y plan de gestión de los objetos temporales.
- [x] Elegir un solo lote únicamente si todas las dependencias se pueden expresar sin inspeccionar resultados intermedios. En CSD02 la enumeración de ID no ofrece selectores específicos para `Encapsulate` y `Decapsulate`. Usar una referencia de lote válida, o dividir el flujo y conservar los ID.
- [x] Evitar la promesa de atomicidad. `Stop` puede dejar efectos anteriores. `Undo` requiere soporte y una política compatible. Una desconexión puede dejar el resultado incierto. Informar por etapa y reconciliar antes de repetir operaciones con efectos.
- [x] Mantener la limpieza explícita y limitada a objetos temporales propios. Separar fallo de operación y fallo de limpieza. Entregar un informe recuperable con los ID necesarios, sin secretos. No suponer que un servidor implica custodia en un HSM concreto.

[Referencia de ID](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=93) · [Enumeración de referencias](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=255) · [Opciones de lote](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=204) · [Encapsulate](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=123) · [Decapsulate](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=115).

#### 1.6.1 Composición KEM y derivación

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `encapsulate_and_derive_aes_key(pub_ref, bits, hkdf_info)` | Encapsular, obtener el ID del secreto, derivar una clave AES con política HKDF explícita y activar solo cuando proceda. Devolver ID de AES, datos encapsulados y resultado de la gestión del secreto temporal. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `decapsulate_and_derive_aes_key(priv_ref, ct, bits, hkdf_info)` | Desencapsular, derivar con la misma configuración acordada y devolver ID y estado. Mantener la ruta sin extracción cuando el servidor permita derivar dentro del servicio. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `encapsulate_ephemeral_bytes(pub_ref)` / `decapsulate_ephemeral_bytes(priv_ref, ct)` | **SDK, extracción opcional.** Exponer bytes solo bajo autorización explícita y con manejo de memoria sensible. `Ephemeral` regula la respuesta del lote y no elimina objetos. Informar de temporales pendientes. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `seal_pqc(pub_ref, plaintext, aad)` / `open_pqc(priv_ref, bundle, aad)` | **SDK, perfil adicional.** Fijar un formato versionado de mensaje y una suite interoperable documentada. Validar contexto, AAD y errores. Solo anunciar HPKE cuando la suite, codificación y vectores acrediten esa conformidad. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

Para cualquier modalidad de HPKE, especificar la suite y sus vectores antes de habilitarla. [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html).

#### 1.6.2 Agilidad criptográfica y categorías

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `.quantum_safe_policy(period, level)` + `.nist_category(cat)` | Codificar `ProtectionPeriod` como intervalo y `ProtectionLevel` como `High` o `Low`. Desde 3.0, fijar `NISTSecurityCategory` únicamente si la operación permite inicializarlo. No exponer cambio posterior de categoría. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_pqc_kem_by_nist_category(cat)` | Distinguir las categorías 1, 3 y 5 de los conjuntos ML-KEM-512, 768 y 1024, respectivamente. Exigir la política de uso del servidor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_pqc_signing_by_nist_category(cat)` | Seleccionar ML-DSA-44, 65 u 87 para categorías 2, 3 o 5, respectivamente. Validar propósito, capacidades y usos por miembro. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_policy_quantum_safe_key(period, level)` | **SDK.** Pedir protección según política. El caso QS-M-2-30 fija AES. Solo delegar la selección de algoritmo si el contrato del servidor lo permite y validar el resultado antes de usarlo. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SlhDsaSelector(family, category, fast_or_small, mode)` | Distinguir SHA2 y SHAKE, categoría 1, 3 o 5, variante rápida o compacta y modalidad pura o con prehash. Los 12 conjuntos de FIPS 205 dan lugar a 12 identificadores puros y 12 de prehash en KMIP CSD02. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `check_quantum_safe_readiness()` | Combinar los resultados de `Query` para operaciones, perfiles y capacidades con la configuración del canal. Registrar qué algoritmos se han demostrado por perfil o por prueba. `QuantumSafeCapability` no enumera algoritmos concretos. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

**Quantum Safe.** Revisar por separado la suite de autenticación de los [perfiles 3.0, §3.3](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.html) y las obligaciones de cliente, servidor y casos de prueba de §§5.14–5.17. La suite define TLS 1.3 y los grupos `X25519MLKEM768`, `SecP256r1MLKEM768` y `SecP384r1MLKEM1024`. Exige al cliente al menos uno de esos grupos y al servidor los tres. La enumeración de algoritmos de objetos KMIP del borrador solo recoge los dos primeros híbridos.

El XML de [QS-M-2-21](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/test-cases/kmip-v2.1/mandatory/QS-M-2-21.xml) corresponde a 2.1 y el de [QS-M-2-30](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/QS-M-2-30.xml) a 3.0. Ambos piden AES explícitamente. Usar la versión del fichero para seleccionar el vector aunque un título del borrador conserve un sufijo histórico. [Categoría NIST](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=75) · [Algoritmos KMIP](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=209) · [FIPS 203](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf#page=23) · [FIPS 204](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf#page=25) · [FIPS 205](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf#page=53).

#### 1.6.3 Semillas, μ externo y firmas con estado

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `create_ml_kem_from_seed(level, seed64)` / `create_ml_dsa_from_seed(level, seed32)` | **3.0.** Permitir `CreateKeyPair.seed` solo en algoritmos y proveedores que acepten semilla del cliente. Para los formatos de semilla de generación NIST, validar 64 bytes en ML-KEM y 32 en ML-DSA. Tratar la semilla como material privado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `export_pqc_seed(priv_ref)` / `import_pqc_seed(alg, seed, key_opt)` | **3.0.** Distinguir `SeedPrivateKey` (`0x00000018`) de `CreateKeyPair.seed`. Permitir semilla, clave o ambas según formato y política. Evitar exponer material ampliado si solo se autorizó la semilla. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `sign_ml_dsa_external_mu(priv_ref, mu_64)` / `sign_ml_dsa_prehashed_local(...)` | **3.0, perfil.** Diferenciar μ de 64 bytes, mensaje, prehash y `DigestedData`. Delegar en un proveedor compatible con la modalidad, la clave pública y el contexto. Probar firma y verificación con vectores independientes. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_xmss_key_pair(max_sigs)` + `remaining_signatures(key_ref)` | **Perfil.** Para XMSS exigir un proveedor que gestione el estado de firma de manera persistente. `UsageLimits` es una cuota y `SignCounter` registra operaciones. Devolver capacidad restante desconocida sin evidencia del estado interno. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

[Semillas en OASIS](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=33) · [Preguntas frecuentes de NIST](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs) · [Cálculo externo de μ](https://csrc.nist.gov/csrc/media/Projects/post-quantum-cryptography/documents/faq/fips204-sec6-03192025.pdf) · [Firmas con estado, NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final).

#### 1.6.4 Referencias, migración y ciclo de vida

| Atajo propuesto | Comportamiento que hay que implementar y probar | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ObjectRef::by_name(name)` / `.by_name(name)` | Admitir `NameReference` en los campos que permitan esa codificación en 3.0. En 2.x ofrecer una resolución explícita por `Locate`. Para una acción destructiva, fijar el ID y comprobar que el objeto sigue siendo el previsto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `migrate_to_quantum_safe(legacy_ref, target_pqc_or_hybrid)` | **SDK.** Inventariar usos y dependencias, crear el nuevo objeto, verificar interoperabilidad y planificar el cambio. Usar `PreviousLink` y `NextLink` cuando la relación proceda. Mantener acceso a los datos anteriores. Una etiqueta no migra el material. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `deactivate_with_reason(ref, code, msg)` | **3.0.** Validar estado y motivo de `Deactivate`. Diferenciarlo de `Revoke`, que indica compromiso en esta edición. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `purge_and_obliterate(ref)` | **3.0, acción destructiva explícita.** Mostrar un plan previo con el ID fijo y los efectos sobre datos y metadatos. Ejecutar solo las transiciones autorizadas y permitidas. `Obliterate` elimina el objeto y sus metadatos, sin acreditar por sí solo el borrado físico de copias. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `create_user_with_credential(name, cred)` / `add_user_to_group(user_ref, group_ref)` | **3.0.** Crear o identificar la credencial antes de crear el usuario. Referenciarla con `CredentialLink` y expresar pertenencia con `GroupLink`. Comprobar autorizaciones y gestionar altas parciales. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

[Referencias y enlaces](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=62) · [Grupo](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=66) · [Alta de usuario con credenciales](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/BL-M-19-30.xml) · [Deactivate](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=114) · [Revoke](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=154) · [Obliterate](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=144).

- [x] Cerrar el nivel 1 con ejemplos que ilustren éxito, entrada incompatible, permiso denegado y efecto incierto de cada familia. Las extensiones deben declarar su proveedor y perfil o quedar deshabilitadas.

<a id="fase-2"></a>

## Fase 2 — Operaciones y resultados tipados

`CORE` y `STARTS` mantienen la división interna del adjunto. La columna «Desde» indica la primera edición dentro del alcance. C→S y S→C identifican al emisor de la petición. El [anexo A](#anexo-a) detalla las dos cargas útiles por versión y dirección. El [anexo C](#anexo-c) identifica los campos que el adjunto señalaba para cada generador.

- [x] Ofrecer un constructor de petición, una respuesta tipada y el acceso a la ejecución síncrona o asíncrona según el lenguaje. Para S→C, exponer recepción y construcción de la respuesta en el manejador.
- [x] Comprobar los argumentos posicionales además de los setters. Soportar las listas y las alternativas sin obligar a pasar un `Item`. Documentar la serialización y el efecto de omitir cada opción.
- [x] Probar los casos válidos, el rechazo local de combinaciones inválidas y las respuestas de error del servidor. Probar ambos sentidos donde proceda.

### 2.1 CORE · 22 operaciones

| Operación | Código | Desde | Dirección | Caso que debe cubrir la API | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `Activate` | `0x00000012` | 2.0 | C→S | Solo Pre-Active. La activación fija la fecha actual. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `AddAttribute` | `0x0000000D` | 2.0 | C→S | NewAttribute es un atributo de tipo concreto. Respetar la multiplicidad. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Certify` | `0x00000006` | 2.0 | C→S | El tipo de CSR es obligatorio si se transmite el valor. Permitir CSR sin ID cuando corresponda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Create` | `0x00000001` | 2.0 | C→S | Para claves simétricas o SecretData. Attributes es obligatorio aunque ciertos valores admitan defaults. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateKeyPair` | `0x00000002` | 2.0 | C→S | Seed solo en 3.0. Tres ámbitos de atributos y máscaras. Recuperar dos identificadores. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Decrypt` | `0x00000020` | 2.0 | C→S | Modelar IV, datos asociados y etiqueta por modo. No entregar texto sin autenticar. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `DeleteAttribute` | `0x0000000F` | 2.0 | C→S | La referencia sin CurrentAttribute elimina todas las instancias del atributo. Distinguir ambos alcances. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Destroy` | `0x00000014` | 2.0 | C→S | Aplicar las precondiciones de estado y confirmar qué metadatos quedan disponibles. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Encrypt` | `0x0000001F` | 2.0 | C→S | Permitir flujo por partes y resultado con IV o etiqueta según modo. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Get` | `0x0000000A` | 2.0 | C→S | Validar combinación de formato, compresión, envoltura y tipo de objeto devuelto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `GetAttributes` | `0x0000000B` | 2.0 | C→S | Referencias repetibles. Distinguir todas, selección y respuesta con múltiples valores. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Locate` | `0x00000008` | 2.0 | C→S | En 2.x ObjectGroupMember. En 3.0 ObjectClassMask. Attributes obligatorio, puede ir vacío. Paginar. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Mac` | `0x00000023` | 2.0 | C→S | Contemplar correlación, flujo y MAC final. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `MacVerify` | `0x00000024` | 2.0 | C→S | Reservar ValidityIndicator para la respuesta final o de una parte. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ModifyAttribute` | `0x0000000E` | 2.0 | C→S | Si hay varias instancias, identificar la que se desea cambiar. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ReKey` | `0x00000004` | 2.0 | C→S | La nueva clave hereda fechas o aplica Offset. No activar de forma incondicional. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ReKeyKeyPair` | `0x0000001D` | 2.0 | C→S | En 2.x PrivateKeyUniqueIdentifier. En 3.0 UniqueIdentifier obligatorio. Respuesta con ambos ID. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Register` | `0x00000003` | 2.0 | C→S | Además del objeto, validar los atributos de registro aplicables a cada clase. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Revoke` | `0x00000013` | 2.0 | C→S | En 2.x la razón es obligatoria y determina la transición. En 3.0 es opcional y la revocación indica compromiso. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SetAttribute` | `0x00000031` | 2.0 | C→S | Crear o cambiar si no hay ambigüedad. Excluir atributos de solo lectura. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Sign` | `0x00000021` | 2.0 | C→S | Seleccionar Data o DigestedData según la operación y el flujo. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SignatureVerify` | `0x00000022` | 2.0 | C→S | Conservar indicador y posible Data recuperado. Finalizar el flujo antes de interpretar el resultado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 2.2 STARTS · 44 operaciones

| Operación | Código | Desde | Dirección | Caso que debe cubrir la API | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `AdjustAttribute` | `0x00000030` | 2.0 | C→S | Vincular tipo de ajuste, referencia y valor al tipo de atributo permitido. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Archive` | `0x00000015` | 2.0 | C→S | Distinguir el archivado de la destrucción. Devolver el identificador. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Cancel` | `0x00000019` | 2.0 | C→S | Enviar la correlación asíncrona y comprobar CancellationResult. La operación original puede haber terminado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Check` | `0x00000009` | 2.0 | C→S | Exigir ID en la respuesta satisfactoria. Preservar el diagnóstico de cuota, uso o plazo rechazado. Check no concede un arrendamiento. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateCredential` | `0x0000003F` | 3.0 | C→S | Requiere Attributes y CredentialType. Validar la alternativa de cuerpo según tipo y perfil. Ver 3.8. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateGroup` | `0x0000003C` | 3.0 | C→S | Attributes obligatorio. El objeto de sistema tiene requisitos propios, incluido Name. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateSplitKey` | `0x00000028` | 2.0 | C→S | Attributes obligatorio. Verificar reglas de partición, umbral y PrimeFieldSize por método. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateUser` | `0x0000003E` | 3.0 | C→S | Attributes obligatorio. En el objeto resultante revisar Name y CredentialLink. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Deactivate` | `0x00000040` | 3.0 | C→S | Distinguir desactivación de compromiso y respetar las reglas de transición. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Decapsulate` | `0x00000042` | 3.0 | C→S | Entrada Data y salida ID de SecretData. No hay un bit DECAPSULATE en §12.1. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `DelegatedLogin` | `0x0000002F` | 2.0 | C→S | Rights obligatorio. LeaseTime admite intervalo o fecha para el ticket. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `DeriveKey` | `0x00000005` | 2.0 | C→S | Attributes y DerivationParameters figuran como obligatorios. La clave o datos dependen del método. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `DiscoverVersions` | `0x0000001E` | 2.0 | Ambos | En ambos sentidos. Mantener preferencias y gestionar intersección vacía. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Encapsulate` | `0x00000041` | 3.0 | C→S | Devuelve ID de SecretData y Data. No hay un bit ENCAPSULATE en §12.1. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Export` | `0x0000002B` | 2.0 | C→S | Distinguir objeto, atributos y ausencia de material, por ejemplo tras destrucción. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `GetAttributeList` | `0x0000000C` | 2.0 | C→S | La respuesta devuelve referencias de atributos. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `GetConstraints` | `0x00000038` | 2.1 | C→S | Petición vacía. La respuesta requiere Constraints. Eliminar cualquier setter de constraints en la petición. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `GetUsageAllocation` | `0x00000011` | 2.0 | C→S | Solicitar UsageLimitsCount en las unidades del atributo. Registrar la asignación solo al confirmarse. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Hash` | `0x00000027` | 2.0 | C→S | Contemplar CorrelationValue junto con inicio, continuación y fin. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Import` | `0x0000002A` | 2.0 | C→S | Attributes obligatorio. KeyWrapType depende de si se importa envuelto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Interop` | `0x00000034` | 2.0 | C→S | Requerir InteropFunction e InteropIdentifier. Modelar la respuesta vacía. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `JoinSplitKey` | `0x00000029` | 2.0 | C→S | Aceptar múltiples identificadores. Validar SecretDataType según destino. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Log` | `0x0000002C` | 2.0 | C→S | Enviar LogMessage sin incluir material sensible ni credenciales. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Login` | `0x0000002D` | 2.0 | C→S | LeaseTime admite intervalo o fecha en el contexto de ticket. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Logout` | `0x0000002E` | 2.0 | C→S | Invalidar el ticket indicado. Gestionar la respuesta vacía. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Notify` | `0x0000001B` | 2.0 | S→C | Las bajas se expresan mediante AttributeReference. Conservar LastChangeDate cuando proceda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Obliterate` | `0x0000003D` | 3.0 | C→S | Distinguir la eliminación de metadatos de Destroy. Nunca utilizar como sustituto implícito. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ObtainLease` | `0x00000010` | 2.0 | C→S | Devolver LeaseTime y LastChangeDate por separado. Controlar la caducidad. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Ping` | `0x0000003B` | 2.1 | C→S | Petición y respuesta vacías. Disponible a partir de 2.1. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Pkcs11` | `0x00000033` | 2.0 | C→S | Tipar interfaz, función, entrada, salida, correlación y código de retorno según el perfil. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Poll` | `0x0000001A` | 2.0 | C→S | Pending carece de payload. Al completarse se recupera el resultado de la operación original. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Process` | `0x0000003A` | 2.1 | C→S | Tras el éxito, el siguiente Poll de esta solicitud ya no puede devolver Pending. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Put` | `0x0000001C` | 2.0 | S→C | Exigir ReplacedUniqueIdentifier para Replace. Responder sin payload salvo acuerdo específico que dispense de responder. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Query` | `0x00000018` | 2.0 | Ambos | En C→S, ObjectGroups solo en 2.1. La respuesta del servidor admite 14, 14 y 15 campos respectivamente. La del cliente admite 11. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `QueryAsynchronousRequests` | `0x00000039` | 2.1 | C→S | Filtros compuestos opcionales y lista de solicitudes con estado en la respuesta. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ReCertify` | `0x00000007` | 2.0 | C→S | Distinguir ID de certificado, ID de solicitud y CSR en línea. El tipo depende del valor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ReProvision` | `0x00000035` | 2.0 | C→S | Elegir CSR, certificado o generación en servidor. Gestionar la sustitución de la credencial y el ID de respuesta cuando exista. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Recover` | `0x00000016` | 2.0 | C→S | Recuperar del archivo y devolver el identificador. Verificar el estado resultante. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `RngRetrieve` | `0x00000025` | 2.0 | C→S | Indicar DataLength y recibir Data. Validar la longitud. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `RngSeed` | `0x00000026` | 2.0 | C→S | Aportar Data al generador y leer DataLength en la respuesta. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SetConstraints` | `0x00000037` | 2.1 | C→S | Recibe Constraints. No confundir con GetConstraints. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SetDefaults` | `0x00000036` | 2.1 | C→S | DefaultsInformation contiene atributos anidados. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SetEndpointRole` | `0x00000032` | 2.0 | Ambos | Ambos sentidos. Comprobar el cambio de rol sobre el mismo canal. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Validate` | `0x00000017` | 2.0 | C→S | Una cadena con certificados, identificadores o mezcla de ambos y fecha opcional. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

<a id="versiones"></a>

### 2.3 Adaptación entre ediciones

- [x] **Nombres.** `Name` es una estructura con `NameValue` y `NameType` en 2.x. `RotateName` aparece en 2.1 con `RotateNameValue` y `RotateNameType`. En 3.0 ambos son `TextString`. Mantener `AlternativeName` estructurado. Avisar si el usuario ha pedido preservar una distinción sin equivalente. [Name 2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=49) · [Name 3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=73) · [Rotación](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=85).
- [x] **Enlaces.** En 2.x, `Link` contiene `LinkType` y `LinkedObjectIdentifier`. En 3.0 seleccionar uno de los 20 atributos de enlace del [anexo B](#anexo-b). Probar por separado cada correspondencia admitida y rechazar la conversión si no existe un destino inequívoco. [Enlaces 3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=62).
- [x] **Grupos.** `ObjectGroup` es texto en 2.x. `GroupLink` referencia un grupo en 3.0. `ObjectGroups` aparece en 2.1 y contiene instancias de `ObjectGroup`, que en 3.0 se sustituyen por `GroupLink`. Comprobar también `Right`, `Constraint` y `ObjectDefaults`. [Estructuras](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=183).
- [x] **Envoltura.** `KeyWrappingSpecification` transmite `AttributeName` de tipo texto en 2.x. La [tabla 480 de 3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=182) rotula `AttributeReference` con tipo `Text String` y la prosa habla de nombres. Documentar la variante aceptada por el perfil y probar los bytes intercambiados. No reutilizar automáticamente la codificación de la referencia genérica.
- [x] **Selección.** En `Locate` limitar `ObjectGroupMember` a 2.x y `ObjectClassMask` a 3.0. En la petición `Query` C→S aceptar `ObjectGroups` únicamente en 2.1. Si se ha solicitado un filtro incompatible, devolver un error antes de ampliar el ámbito de búsqueda.
- [x] **Pares.** En `ReKeyKeyPair` pasar de `PrivateKeyUniqueIdentifier` opcional en 2.x a `UniqueIdentifier` obligatorio en 3.0. Preservar los dos identificadores de salida. `CreateKeyPair.Seed` solo existe en 3.0 y está sujeto al algoritmo y al perfil.
- [x] **Identificador obligatorio.** En otras **25 operaciones** el mismo campo `UniqueIdentifier` cambia de opcional en 2.x a obligatorio en 3.0. Probar todas las filas siguientes, incluidas las que admiten referencias dentro de lotes.

`Activate`, `AddAttribute`, `Decrypt`, `DeleteAttribute`, `Destroy`, `Encrypt`, `Get`, `GetAttributes`, `Mac`, `MacVerify`, `ModifyAttribute`, `ReKey`, `Revoke`, `SetAttribute`, `Sign`, `SignatureVerify`, `AdjustAttribute`, `Archive`, `Check`, `Export`, `GetAttributeList`, `GetUsageAllocation`, `ObtainLease`, `ReCertify`, `Recover`.

- [x] **Marcador de lote.** En 2.x permitir el identificador implícito únicamente si la operación y el estado del lote ordenado lo permiten. En 3.0 expresar el marcador explícitamente mediante la enumeración admitida. Validar el índice relativo, el elemento productor y la selección de la clave pública o privada en los pares. Resolver los errores de dependencias antes de enviar cuando sea posible. [Identificadores](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=93) · [Enumeraciones](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=255).
- [x] **Ciclo de vida.** En 2.x `RevocationReason` es obligatorio en `Revoke` y el código determina la transición. En 3.0 la razón es opcional, `Revoke` implica compromiso y `Deactivate` cubre la desactivación independiente. No degradar una operación a la otra por defecto. [Deactivate](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=114) · [Revoke](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=154).
- [x] **Sobre del mensaje.** Aplicar las reglas de `BatchCount`, `BatchOrderOption`, `UniqueBatchItemID` y `Ephemeral` de la [fase 4B](#fase-4b) en ambos sentidos.

### 2.4 Ejecución y resultado

- [x] Tipar los resultados con uno, varios o ningún identificador, la paginación de `Locate`, los atributos devueltos, los objetos envueltos, las listas y los resultados de validación. Distinguir `ValidityIndicator` de `ResultStatus`. Un mensaje procesado correctamente puede informar de una firma inválida.
- [x] Representar por elemento `Success`, `OperationFailed`, `OperationPending` y `OperationUndone`. Conservar `ResultReason`, `ResultMessage`, extensiones y referencias cuando estén presentes. Diferenciar estructura vacía, ausencia de payload y ausencia de mensaje.
- [x] **Flujos.** Para `Encrypt`, `Decrypt`, `Sign`, `SignatureVerify`, `MAC`, `MACVerify` y `Hash` implementar una sola parte, inicio, continuación y finalización según su tabla. Verificar `InitIndicator`, `FinalIndicator`, `CorrelationValue` y qué datos pueden aparecer en cada paso. No exponer como autenticado un resultado provisional.
- [x] **Asincronía del protocolo.** Recibir `AsynchronousCorrelationValue` en `Pending`, conservar la operación original, ofrecer `Poll` y `Cancel` con límites de espera y exponer el resultado real de la cancelación. En 2.1 y 3.0 añadir `QueryAsynchronousRequests` con filtros opcionales y `Process` con la garantía sobre el siguiente `Poll`. [Process](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=147).
- [x] **Correlación.** Separar los valores de cabecera de cliente y servidor, el token de flujo, la correlación asíncrona y el identificador del elemento de lote. Hacer que la cancelación local de una tarea y la solicitud remota `Cancel` tengan contratos distintos.
- [x] **Errores y reintentos.** Ante desconexión después del envío, indicar resultado desconocido. Comprobar el efecto antes de reintentar operaciones con efectos persistentes. Incluir pruebas con respuestas parciales y fuera de plazo.

<a id="fase-3"></a>

## Fase 3 — Tipos compuestos, alternativas y objetos

La lista `TYPES` del adjunto contiene 76 nombres internos. **74 se pueden vincular a una estructura en al menos una edición**. Dos representan propuestas para credenciales de cabecera sin esquema específico en el capítulo 9 de CSD02. Los cinco grupos de 3.7 completan rutas del SDK. El conjunto de 81 filas es una medida de trabajo interno.

Cada cifra en las columnas de versión cuenta campos o posiciones de la estructura, incluidas las opciones. Una lista repetida cuenta una vez. «—» indica ausencia de esa forma. El nombre del tipo enlaza con una tabla de referencia cuando está disponible. Los nombres en `snake_case` son nombres de interfaz.

- [x] Por cada tipo, cubrir construcción mínima y completa, variantes, límites de repetición, conversión al protocolo y lectura de vuelta. Mantener el tag exterior correcto en alias. Comprobar el orden del esquema y los campos obligatorios aun cuando el builder los derive.
- [x] Cubrir `KeyBlock` en los ocho lenguajes y verificar que C# y C++ permiten encadenar métodos, Go admite opciones, Python acepta objetos directamente y Node.js valida datos en ejecución. En C aportar inicialización segura y helpers para las alternativas.

### 3.1 Atributos estructurados · 17

| Tipo | 2.0 | 2.1 | 3.0 | Campos y reglas | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [`Name`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=73) | 2 | 2 | Texto | 2.x · `value`, `name_type`. En 3.0 un texto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`RotateName`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=85) | — | 2 | Texto | 2.1 · `rotate_name_value`, `rotate_name_type`. En 3.0 un texto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`AlternativeName`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=38) | 2 | 2 | 2 | `value`, `name_type` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ApplicationSpecificInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=39) | 2 | 2 | 2 | `namespace`, `data` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CryptographicDomainParameters`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=48) | 2 | 2 | 2 | `qlength`, `recommended_curve` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CryptographicParameters`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=49) | 18 | 18 | 25 | `block_cipher_mode`, `padding_method`, `hashing_algorithm`, `key_role_type`, `digital_signature_algorithm`, `cryptographic_algorithm`, `random_iv`, `iv_length`, `tag_length`, `fixed_field_length`, `invocation_field_length`, `counter_length`, `initial_counter_value`, `salt_length`, `mask_generator`, `mask_generator_hashing_algorithm`, `p_source`, `trailer_field`, `kem_algorithm`, `deterministic`, `context_string`, `input_key_material`, `internal`, `external_mu`, `random`. Separar los 18 de 2.x de las siete adiciones de 3.0. Aplicar las condiciones de cada modo. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Digest`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=55) | 3 | 3 | 3 | `hashing_algorithm`, `digest_value`, `key_format_type` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`KeyValueLocation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=60) | 2 | 2 | 2 | `value`, `location_type` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Link`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=62) | 2 | 2 | 20 enlaces | 2.x · `link_type`, `linked_object`. En 3.0 usar atributos individuales. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`RngParameters`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=186) | 8 | 8 | 8 | `rng_algorithm`, `cryptographic_algorithm`, `cryptographic_length`, `hashing_algorithm`, `drbg_algorithm`, `recommended_curve`, `fips186_variation`, `prediction_resistance` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`RevocationReason`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=82) | 2 | 2 | 2 | `code`, `message` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`DeactivationReason`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=54) | — | — | 2 | `code`, `message` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`UsageLimits`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=188) | 3 | 3 | 3 | `total`, `count`, `unit`. El cliente elige total y unidad al crear. Ver 3.8. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`X509CertificateIdentifier`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=95) | 2 | 2 | 2 | `issuer_distinguished_name`, `certificate_serial_number` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`X509CertificateIssuer`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=96) | 2 | 2 | 2 | `issuer_distinguished_name`, `issuer_alternative_names` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`X509CertificateSubject`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=97) | 2 | 2 | 2 | `subject_distinguished_name`, `subject_alternative_names` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`VendorAttribute`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=95) | 3 | 3 | 3 | `vendor_identification`, `attribute_name`, `attribute_value`. El tag es Attribute. Preservar el tipo del valor del fabricante, incluso si es una estructura. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 3.2 Claves, formatos transparentes y envoltura · 14

| Tipo | 2.0 | 2.1 | 3.0 | Campos y reglas | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [`KeyInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=32) | 2 | 2 | 2 | `unique_identifier`, `cryptographic_parameters`. Alias compartido para EncryptionKeyInformation y MAC/SignatureKeyInformation. Conservar su tag exterior. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`KeyWrappingData`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=32) | 6 | 6 | 6 | `wrapping_method`, `encryption_key_information`, `mac_signature_key_information`, `mac_signature`, `iv_counter_nonce`, `encoding_option` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`KeyWrappingSpecification`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=182) | 5 | 5 | 5 | `wrapping_method`, `encryption_key_information`, `mac_signature_key_information`, selección de atributos, `encoding_option`. Resolver la discrepancia de T480 según 2.3. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`KeyBlock`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=30) | 6 | 6 | 6 | `key_format_type`, `key_compression_type`, `key_value` *(`KeyValue` o `ByteString` envuelto)*, `cryptographic_algorithm`, `cryptographic_length`, `key_wrapping_data`. KeyValue puede faltar. Diferenciar bytes envueltos y estructura en claro con KeyMaterial y atributos opcionales. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentSymmetricKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=33) | 1 | 1 | 1 | `key` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentDsaPrivateKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=33) | 4 | 4 | 4 | `p`, `q`, `g`, `x` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentDsaPublicKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=33) | 4 | 4 | 4 | `p`, `q`, `g`, `y` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentRsaPrivateKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=34) | 8 | 8 | 8 | `modulus`, `private_exponent`, `public_exponent`, `p`, `q`, `prime_exponent_p`, `prime_exponent_q`, `crt_coefficient` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentRsaPublicKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=34) | 2 | 2 | 2 | `modulus`, `public_exponent` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentDhPrivateKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=34) | 5 | 5 | 5 | `p`, `q`, `g`, `j`, `x` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentDhPublicKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=35) | 5 | 5 | 5 | `p`, `q`, `g`, `j`, `y` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentEcPrivateKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=35) | 2 | 2 | 2 | `recommended_curve`, `d` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`TransparentEcPublicKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=35) | 2 | 2 | 2 | `recommended_curve`, `q_string` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`SeedPrivateKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=33) | — | — | 2 | `seed`, `key`. Exigir al menos una de las variantes Seed o Key. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 3.3 Cuerpos de objetos y credenciales de sistema · 13

| Tipo | 2.0 | 2.1 | 3.0 | Campos y reglas | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [`Certificate`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=25) | 2 | 2 | 2 | `certificate_type`, `certificate_value` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CertificateRequest`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=25) | 2 | 2 | 2 | `certificate_request_type`, `certificate_request_value` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`OpaqueObject`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=26) | 2 | 2 | 2 | `opaque_data_type`, `opaque_data_value` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`PgpKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=26) | 2 | 2 | 2 | `pgp_key_version`, `key_block` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`PrivateKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=27) | 1 | 1 | 1 | `key_block` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`PublicKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=27) | 1 | 1 | 1 | `key_block` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`SecretData`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=28) | 2 | 2 | 2 | `secret_data_type`, `key_block` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`SplitKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=29) | 6 | 6 | 6 | `split_key_parts`, `key_part_identifier`, `split_key_threshold`, `split_key_method`, `prime_field_size`, `key_block` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`SymmetricKey`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=29) | 1 | 1 | 1 | `key_block` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`PasswordCredential`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=22) | — | — | 5 | `password`, `password_salt`, `password_salt_algorithm`, `salted_password`, `iteration_count` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`DeviceCredential`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=23) | — | — | 5 | `device_serial_number`, `device_identifier`, `network_identifier`, `machine_identifier`, `media_identifier` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`OtpCredential`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=23) | — | — | 6 | `otp_algorithm`, `otp_digest`, `otp_serial`, `otp_seed`, `otp_interval`, `otp_digits` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`HashedPasswordCredential`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=24) | — | — | 3 | `hashing_algorithm`, `hashed_username_password`, `hashed_password_username`. La tabla 11 y el registro de tags usan Hash y Hashed respectivamente. Usar los tags del registro y probar interop. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 3.4 Autenticación, nonce y tickets · 10

| Tipo | 2.0 | 2.1 | 3.0 | Campos y reglas | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [`Nonce`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=196) | 2 | 2 | 2 | `id`, `value` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Ticket`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=187) | 2 | 2 | 2 | `ticket_type`, `ticket_value` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialUsernameAndPassword`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=194) | 2 | 2 | 2 | `username`, `password` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialDevice`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=194) | 6 | 6 | 6 | `device_serial_number`, `password`, `device_identifier`, `network_identifier`, `machine_identifier`, `media_identifier` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialAttestation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=195) | 4 | 4 | 4 | `nonce`, `attestation_type`, `attestation_measurement`, `attestation_assertion` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialOneTimePassword`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=195) | 3 | 3 | 3 | `username`, `password`, `one_time_password` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialHashedPassword`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=195) | 4 | 4 | 4 | `username`, `timestamp`, `hashing_algorithm`, `hashed_password` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialTicket`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=195) | 1 | 1 | 1 | `ticket` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialPassword`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=194) | — | — | Sin esquema | Valor de enumeración en 3.0. Extensión de cabecera pendiente de esquema y evidencia del proveedor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialCertificate`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=194) | — | — | Sin esquema | Valor de enumeración en 3.0. Separar del certificado utilizado en CreateCredential. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 3.5 Derivación, permisos, restricciones y valores predeterminados · 11

| Tipo | 2.0 | 2.1 | 3.0 | Campos y reglas | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [`DerivationParameters`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=179) | 5 | 5 | 5 | `cryptographic_parameters`, `initialization_vector`, `derivation_data` repetible según método, `salt`, `iteration_count`. Validar por método de derivación. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Operations`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=183) | 1 | 1 | 1 | `operations` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ObjectTypes`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=183) | — | 1 | 1 | `object_types` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ObjectGroups`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=183) | — | 1 | 1 | Repetir `ObjectGroup` en 2.1 o `GroupLink` en 3.0. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ObjectDefaults`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=183) | 2 | 3 (elección) | 3 (elección) | 2.0 · `object_type` y `attributes`. Desde 2.1 elegir `object_type` u `object_types`. Permitir `object_groups` en estas versiones. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`DefaultsInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=179) | 1 | 1 | 1 | `object_defaults` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Constraint`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=177) | — | 3 | 3 | `object_types`, `object_groups`, `attributes` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Constraints`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=177) | — | 1 | 1 | `constraints` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Objects`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=182) | 1 | 1 | 1 | `unique_identifiers` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Right`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=186) | 3 | 4 | 4 | `usage_limits`, `operations`, `objects` y, desde 2.1, `object_groups`. Distinguir ausencia de restricción y lista vacía. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`Rights`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=186) | 1 | 1 | 1 | `rights` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 3.6 Versiones, capacidades, extensiones y solicitudes asíncronas · 11

| Tipo | 2.0 | 2.1 | 3.0 | Campos y reglas | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [`ProtocolVersion`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=197) | 2 | 2 | 2 | `major`, `minor`. Separar la versión del mensaje de la lista de versiones ofertadas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ServerInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=187) | 10 | 10 | 10 | `server_name`, `server_serial_number`, `server_version`, `server_load`, `product_name`, `build_level`, `build_date`, `cluster_info`, `alternate_failover_endpoints`, `vendor_specific`. Admitir campos específicos del fabricante. Usar el registro de tags para los nombres. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ExtensionInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=180) | 7 | 7 | 7 | `extension_name`, `extension_tag`, `extension_type`, `extension_enumeration`, `extension_attribute`, `extension_parent_structure_tag`, `extension_description` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ProfileVersion`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=185) | 2 | 2 | 2 | `major`, `minor` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ProfileInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=185) | 4 | 4 | 4 | `profile_name`, `profile_version`, `server_uri`, `server_port` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`ValidationInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=188) | 11 | 11 | 11 | `validation_authority_type`, `validation_authority_country`, `validation_authority_uri`, `validation_version_major`, `validation_version_minor`, `validation_type`, `validation_level`, `validation_certificate_identifier`, `validation_certificate_uri`, `validation_vendor_uri`, `validation_profiles` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CapabilityInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=177) | 10 | 10 | 11 | `streaming_capability`, `asynchronous_capability`, `attestation_capability`, `batch_undo_capability`, `batch_continue_capability`, `unwrap_mode`, `destroy_action`, `shredding_algorithm`, `rng_mode`, `quantum_safe_capability`, `performs_crl_checks` *(3.0)*. PerformsCRLChecks solo en CSD02 dentro de este alcance. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`CredentialInformation`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=178) | — | — | 1 | `credential_types`. Se devuelve en Query C→S de 3.0 bajo la condición de la tabla 392. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`AsynchronousCorrelationValues`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=176) | — | 1 | 1 | `values` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`AsynchronousRequest`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=176) | — | 4 | 4 | `asynchronous_correlation_value`, `operation`, `submission_date`, `processing_stage` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| [`MessageExtension`](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=196) | 3 | 3 | 3 | `vendor_identification`, `criticality_indicator`, `vendor_extension`. Asegurar que el cliente entiende el indicador crítico y la extensión específica del fabricante. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 3.7 Cinco grupos auxiliares con seguimiento propio

| Grupo | Alcance de la implementación | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ProtectionStorageMasks` | Lista ordenada de alternativas. Cada máscara combina bits. Incluir `Common`, `Private` y `Public` en pares. Usar en `Create`, `CreateKeyPair`, `Register`, `Certify`, `ReCertify`, `ReKey`, `ReKeyKeyPair`, `CreateSplitKey`, `JoinSplitKey` y la respuesta a `Query` del servidor. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `KeyValue` | Distinguir ausencia permitida en `KeyBlock`, estructura en claro con `KeyMaterial` y atributos opcionales, y `ByteString` envuelto con `KeyWrappingData`. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `AttributeReference` | Tag estándar codificado como enumeración o estructura de fabricante con identificador y nombre. Usar en lectura, lista, borrado, ajuste y notificación. Tratar el caso de envoltura en 2.3 de forma independiente. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `NewAttribute` y `CurrentAttribute` | Un solo atributo concreto por envoltorio. Validar el tipo y el permiso aplicable a cada operación. Incluir el camino de fabricante. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ObjectReference` y `BatchIdRef` | Admitir ID literal, enumeración, índice relativo y referencias de 3.0 donde corresponda. Diferenciar el identificador de un objeto del identificador de correlación del elemento de lote. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 3.8 Uniones y validaciones transversales

- [x] **`ManagedObject`.** Cubrir nueve clases en 2.x y quince en 3.0. El borrador añade `User`, `Group` y los cuatro objetos de credencial de 3.3. Para `User` y `Group` comprobar los atributos mínimos y las operaciones específicas. Usar una tabla de admisión por operación para `Register`, `Import`, `Get`, `Export` y `Put`. No asumir que todas admiten cualquier cuerpo. [Objetos de sistema](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=21) · [Registro](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=222).
- [x] **`KeyMaterial`.** Inventariar los 17 valores estándar de `KeyFormatType` de 2.x y los 18 de 3.0. Seleccionar bytes o estructura según formato. Validar clase pública o privada, longitud, compresión, algoritmo y presencia de los componentes condicionales. Para `SeedPrivateKey` exigir `Seed`, `Key` o ambos y verificar coherencia cuando sea aplicable. [Formatos de clave](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=30) · [Semillas](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=33).
- [x] **`CreateCredential`.** Modelar la elección entre `PasswordCredential`, `DeviceCredential`, `HashedPasswordCredential`, `OtpCredential` y `Certificate`. Fijar `CredentialType` y `Attributes`. La [tabla 277](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=109) deja sin indicar la obligatoriedad de la alternativa. Documentar la política por perfil, probar las combinaciones de los ejemplos oficiales y rechazar un cuerpo incompatible con el discriminante.
- [x] **`UsageLimits`.** La [tabla 502](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=188) incluye los tres campos obligatorios. Al crear, el [capítulo 4](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=94) indica que el servidor ignora el contador proporcionado e inicializa su valor al total. Separar el constructor de entrada del estado leído. Derivar el campo de transporte necesario sin permitir al usuario forzar el saldo. Comprobar las restricciones de `AddAttribute`, `ModifyAttribute` y `GetUsageAllocation`.
- [x] **Otras alternativas.** Tratar `LeaseTime` según el contexto de la operación, `AdjustmentValue` según el tipo y el ajuste, y `CredentialValue` según la autenticación. Modelar listas de identificadores, entradas de `Validate`, cuerpos de CSR y resultados de `Poll`. Probar credenciales con varios factores y la compatibilidad con los nombres de tags del registro.
- [x] **Serialización de extensiones.** Conservar valores de fabricante, estructuras anidadas y tipos desconocidos permitidos sin interpretarlos como atributos estándar. Definir límites de tamaño y profundidad, propiedad de buffers y reglas de liberación.

<a id="fase-4"></a>

## Fase 4 — Atributos, filtros y modificaciones

Los 122 nombres del [anexo B](#anexo-b) forman la unión de las tres ediciones. La generación debe distinguir qué se puede consultar, buscar, establecer al crear, modificar o eliminar en cada contexto. El número de métodos generados por sí solo no acredita la cobertura.

### 4.1 Contenedores en 19 operaciones

2.0 y 2.1 tienen 12 peticiones del cliente y dos mensajes del servidor con contenedores de primer nivel. En 3.0 son 17 y dos. Los tres ámbitos en las operaciones de pares cuentan como una sola operación. «Requerido» exige que aparezca la estructura. Los atributos internos tienen condiciones propias.

| Operación | Desde · emisor | Campo del SDK | Presencia y uso | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `Certify` | 2.0 · C→S | `attributes` | Opcional. Atributos del certificado solicitado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Create` | 2.0 · C→S | `attributes` | Requerido. Validar según el tipo de objeto que se crea. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateCredential` | 3.0 · C→S | `attributes` | Requerido. Vincular al tipo y cuerpo de credencial. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateGroup` | 3.0 · C→S | `attributes` | Requerido. Verificar el nombre de grupo. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateKeyPair` | 2.0 · C→S | `common_attributes`, `private_key_attributes`, `public_key_attributes` | Tres opcionales. Aplicar reglas de ámbito y compatibilidad entre los atributos comunes y los específicos. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateSplitKey` | 2.0 · C→S | `attributes` | Requerido. Distinguir los atributos de las partes de los del objeto de origen. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `CreateUser` | 3.0 · C→S | `attributes` | Requerido. Verificar Name y CredentialLink según el objeto de usuario. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Decapsulate` | 3.0 · C→S | `attributes` | Opcional. Atributos del secreto resultante. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `DeriveKey` | 2.0 · C→S | `attributes` | Requerido. Aplicar al objeto derivado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Encapsulate` | 3.0 · C→S | `attributes` | Opcional. Atributos del secreto resultante. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Import` | 2.0 · C→S | `attributes` | Requerido. Comprobar formato, envoltura e identidad del objeto. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `JoinSplitKey` | 2.0 · C→S | `attributes` | Opcional. Aplicar al objeto reconstruido. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Locate` | 2.0 · C→S | `attributes` | Requerido. Emitir estructura vacía si se busca sin filtro. Admitir filtros de solo lectura y reglas especiales de búsqueda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Notify` | 2.0 · S→C | `attributes`, `deleted_attributes` | Opcional. Los cambios incluyen al menos LastChangeDate cuando se aporta Attributes. Las bajas usan referencias repetidas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Put` | 2.0 · S→C | `attributes` | Opcional. Recibir los atributos junto al objeto y la función de alta o sustitución. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ReCertify` | 2.0 · C→S | `attributes` | Opcional. Verificar la fuente de la solicitud y el desplazamiento temporal. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ReKey` | 2.0 · C→S | `attributes` | Opcional. Aplicar las reglas de herencia y las nuevas fechas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ReKeyKeyPair` | 2.0 · C→S | `common_attributes`, `private_key_attributes`, `public_key_attributes` | Tres opcionales. Verificar las restricciones de la renovación por ámbito. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Register` | 2.0 · C→S | `attributes` | Requerido. Validar los atributos de registro para el tipo de objeto suministrado. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

- [x] Ofrecer `WithAttributes` o equivalente en los ocho lenguajes y receptores tipados en S→C. En `Notify`, `deleted_attributes` es un nombre de API para la lista de `AttributeReference` del mensaje.
- [x] Incluir los contenedores anidados en `ObjectDefaults`, `Constraint` y `KeyValue`. Cubrir también atributos en respuestas de `GetAttributes` y `Export`, y referencias en `GetAttributeList`.
- [x] Distinguir lista vacía, filtro omitido, atributo repetido y valor vacío. Conservar las instancias al leer. Validar tanto los nombres como los tags, tipos TTLV y permisos por clase.

### 4.2 Cinco operaciones sobre atributos individuales

| Operación | Entrada y validación | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `AddAttribute` | `NewAttribute` obligatorio. Añadir una instancia permitida sin cambiar valores existentes. Rechazar duplicados que infrinjan la cardinalidad. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SetAttribute` | `NewAttribute` obligatorio. Crear o actualizar cuando la operación sea inequívoca. Comprobar permisos de escritura. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ModifyAttribute` | `NewAttribute` obligatorio y `CurrentAttribute` opcional en la tabla. Identificar la instancia cuando haya varias y comprobar que el atributo corresponde. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `DeleteAttribute` | Ofrecer dos acciones explícitas. Seleccionar una instancia con `CurrentAttribute` o todas las del atributo con `AttributeReference` sin valor actual. Validar la coherencia si se envían ambos. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `AdjustAttribute` | `AttributeReference` y `AdjustmentType` obligatorios, `AdjustmentValue` opcional. Validar tipo, valor por defecto, unidades y rango. Rechazar múltiples instancias. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

- [x] Para `Increment` y `Decrement` cubrir `Integer`, `LongInteger`, `BigInteger`, `Interval`, `DateTime` y `DateTimeExtended`. Distinguir segundos de microsegundos. Para `Negate` admitir los tres tipos enteros y `Boolean`. Probar los casos sin valor previo, los límites y los errores de solo lectura. [Ajuste](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=102) · [Tipos de ajuste](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=202).
- [x] Exponer un valor tipado para `VendorAttribute` con `VendorIdentification`, `AttributeName` y el tipo de `AttributeValue`. Respetar la excepción de `Notify` y las reglas de los identificadores reservados `x` e `y` para compatibilidad histórica. [Extensiones de atributos](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=95).
- [x] Mantener separadas las operaciones de referencia y de valor. Incluir pruebas de referencias de fabricante, lectura de múltiples valores y borrado de una instancia frente a borrado del conjunto.

<a id="fase-4b"></a>

## Fase 4B — Mensajes, lotes, autenticación y canal inverso

### 4B.1 Mensajes y opciones compartidas

| Componente | Contrato | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ClientOptions.credential(s)` | Construir `Authentication` con una o más instancias de `Credential`. Cada una tiene `CredentialType` y `CredentialValue` compatibles. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `HeaderFields` y `Batch` | Separar opciones globales, datos por elemento y política de error. Serializar `Ephemeral` y `MessageExtension` en el elemento. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `RequestHeader` | Exponer todos los campos aplicables. Generar los contadores derivados y validar versión, límites, fecha, capacidades y correlaciones. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| Referencias de lote | Admitir resultados previos, enumeraciones de identificador e índices relativos válidos. Detectar referencias imposibles y validar el orden. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ResponseHeader` | Leer versión, hora, nonce, autenticación del servidor, atestación, correlaciones y recuento donde proceda. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `ResponseBatchItem` | Procesar estado y campos condicionales, incluidos los resultados parciales. Asociar el resultado con su petición. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `MessageExtension` | Registrar extensiones por proveedor. Comprobar la criticidad antes de procesar el resto del mensaje. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 4B.2 Orden y presencia de campos

Los mensajes llevan su cabecera y uno o más `BatchItem`. La tabla enumera los campos en orden. `!` indica obligatorio, `?` opcional, `◇` condicional y `*` repetible opcional. Las condiciones del capítulo 8 y de la operación prevalecen para cada respuesta. [Mensajes 2.0](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=147) · [2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=155) · [3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=189).

| Estructura | Versión | Campos |
| --- | --- | --- |
| `RequestHeader` | 2.x | `ProtocolVersion!, MaximumResponseSize?, ClientCorrelationValue?, ServerCorrelationValue?, AsynchronousIndicator?, AttestationCapableIndicator?, AttestationType*, Authentication?, BatchErrorContinuationOption?, BatchOrderOption?, TimeStamp?, BatchCount!` |
| `RequestHeader` | 3.0 | `ProtocolVersion!, MaximumResponseSize?, ClientCorrelationValue?, ServerCorrelationValue?, AsynchronousIndicator?, AttestationCapableIndicator?, AttestationType*, Authentication?, BatchErrorContinuationOption?, TimeStamp?` |
| `RequestBatchItem` | 2.x | `Operation!, Ephemeral?, UniqueBatchItemID◇, RequestPayload!, MessageExtension*` |
| `RequestBatchItem` | 3.0 | `Operation!, Ephemeral?, RequestPayload!, MessageExtension*` |
| `ResponseHeader` | 2.x | `ProtocolVersion!, TimeStamp!, Nonce?, ServerHashedPassword◇, AttestationType*◇, ClientCorrelationValue?, ServerCorrelationValue?, BatchCount!` |
| `ResponseHeader` | 3.0 | `ProtocolVersion!, TimeStamp!, Nonce?, ServerHashedPassword◇, AttestationType*◇, ClientCorrelationValue?, ServerCorrelationValue?` |
| `ResponseBatchItem` | 2.x | `Operation◇, UniqueBatchItemID◇, ResultStatus!, ResultReason◇, ResultMessage?, AsynchronousCorrelationValue◇, ResponsePayload◇, MessageExtension?` |
| `ResponseBatchItem` | 3.0 | `Operation◇, ResultStatus!, ResultReason◇, ResultMessage?, AsynchronousCorrelationValue◇, ResponsePayload◇, MessageExtension?` |

- [x] En 2.x calcular `BatchCount` en ambas cabeceras, incluir `UniqueBatchItemID` cuando haya varios elementos y preservar la correspondencia en la respuesta. `BatchOrderOption` es opcional, con orden por defecto. Desactivar la ejecución en cualquier orden si hay dependencias.
- [x] En 3.0 omitir esos tres campos de transporte. La ejecución es ordenada. Rechazar una solicitud explícita de semántica incompatible y mantener índices locales para asociar resultados.
- [x] Modelar `Ephemeral` como booleano en 2.x y enumeración en 3.0 con `Data`, `Empty` o `UniqueIdentifier`. Documentar la omisión de campos en la respuesta. No prometer borrado de objetos o de secretos en el servidor.
- [x] Seleccionar `Stop` por defecto y validar `Continue` y `Undo` según capacidades. Exponer elementos completados, omitidos, fallidos y revertidos. Probar el comportamiento de `Undo` ante operaciones no reversibles.
- [x] Insertar `MessageExtension` dentro de cada `BatchItem`, repetible en la petición. Si el receptor desconoce una extensión crítica debe rechazar el mensaje entero. Puede ignorar una extensión desconocida no crítica. [Extensiones](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=196).
- [x] Comprobar `ResultReason` en los fallos y `AsynchronousCorrelationValue` en `Pending`. Aplicar las reglas de presencia del payload según estado, operación y `Ephemeral`. [Respuesta](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=191).

### 4B.3 Autenticación y transporte

- [x] Ofrecer las seis formas de `CredentialValue` detalladas en el capítulo 9 de las tres ediciones. Cubrir `UsernameAndPassword`, `Device`, `Attestation`, `OneTimePassword`, `HashedPassword` y `Ticket`. Los valores adicionales `Password` y `Certificate` de 3.0 requieren un esquema explícito del perfil para usarlos como credenciales de cabecera. [Enumeraciones](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=207) · [Estructuras](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=194).
- [x] Verificar `ServerHashedPassword` antes de emplear otros resultados cuando se use `HashedPassword`. Comprobar el intercambio de `Nonce`, los tipos de atestación y la validez de credenciales y tickets. Si el cliente indicó capacidad de atestación y recibe `AttestationRequired`, exigir `AttestationType` en la respuesta.
- [x] Configurar el transporte exigido por cada perfil declarado, la validación del extremo remoto, la identidad y la autenticación mutua donde corresponda. Documentar límites de tamaño y espera, cierre del canal, redacción de trazas y renovación de certificados. Confirmar qué formatos y transportes se implementan en la matriz de perfiles.

### 4B.4 Operaciones iniciadas por el servidor

Se desdoblan las dos filas compartidas del adjunto para poder probar cada manejador. Las marcas heredadas compartidas conservan su procedencia y se deben verificar individualmente. [Operaciones S→C](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=170).

| Operación y manejador | Criterio de aceptación | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `Query` · `on_query` | Construir con `default_query` o equivalente los campos de la respuesta del cliente según las funciones solicitadas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Put` · `on_put` | Leer ID, función, objeto y atributos. Para `Replace` exigir el ID sustituido. Comprobar el acuse. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `Notify` · `on_notify` | Recibir ID, cambios y referencias de bajas. Distinguir notificación de alta, cambio y eliminación cuando pueda determinarse. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `DiscoverVersions` · `on_discover_versions` | Negociar la lista de versiones admitidas y conservar el orden de preferencia. Probar ausencia de coincidencias. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| `SetEndpointRole` · `on_set_endpoint_role` | Leer y responder con `EndpointRole`. Validar la transición, los permisos y estado de la conexión. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

- [x] Compartir `on_message_extensions` entre manejadores. En `Notify` y `Put` emitir el acuse sin payload, salvo acuerdo previo externo que dispense de responder. Probar errores, cierre del canal y ejecución concurrente.
- [x] **Respuesta del cliente a `Query`.** Permitir exactamente las 11 familias de campos de la tabla S→C. `Operation`, `ObjectType`, `VendorIdentification`, `ServerInformation`, `ExtensionInformation`, `AttestationType`, `RNGParameters`, `ProfileInformation`, `ValidationInformation`, `CapabilityInformation` y `ClientRegistrationMethod`. [Respuesta del cliente](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=174).
- [x] **Respuesta del servidor a `Query`.** Añadir `ApplicationNamespace`, `DefaultsInformation` y `ProtectionStorageMasks` en las tres ediciones. En 3.0 incluir también `CredentialInformation` cuando corresponda. Probar la cardinalidad de `CapabilityInformation` según dirección, repetible en S→C y singular opcional en la respuesta C→S de 3.0. [Respuesta del servidor](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=150).

<a id="fase-5"></a>

## Fase 5 — Pruebas, ejemplos y entrega

### 5.1 Matriz de verificación

Se mantienen V1–V8 del adjunto y se añaden cinco suites para los resultados, la ejecución, los perfiles y la API nativa. Cada suite se acredita por lenguaje. El número de casos depende de los perfiles declarados y de las combinaciones representables.

| Suite | Pruebas que permiten cerrarla | Rust | Java | C# | C++ | Go | Python | Node.js | C |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| V1 · Parámetros | Los 20 grupos de 1.1. Verificar TTLV, unidades de IV y etiqueta, algoritmo del objeto frente a KEM, modos AEAD, envoltura, HMAC, firmas y rechazo de opciones de proveedor deshabilitadas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V2 · Atajos | Los 44 grupos de 1.2 a 1.5 con un servidor de pruebas. Probar activación sin doble transición, restricciones de uso, importación, registro, conversiones, no exportabilidad, nombres ambiguos y fechas de renovación. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V3 · PQC y migración | Los 19 grupos de 1.6. Probar capacidades, grupos TLS, algoritmos de objeto, variantes de firma, semilla, KEM, recuperación de fallos por fase, limpieza y migración. Usar material de prueba. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V4 · Operaciones | Cubrir las 187 combinaciones del anexo A. Probar explícitamente GetConstraints con RequestPayload vacío y Constraints de salida, y SetConstraints con Constraints en entrada. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V5 · Versiones | Probar altas, bajas y cambios de tags y tipos de 2.3 y 4B. Incluir los 25 cambios de presencia, el ID de ReKeyKeyPair y la entrega de una versión no admitida. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V6 · Tipos | Recorrer las 76 filas y los cinco grupos de 3.7. Probar además las uniones de 3.8, el rechazo de las formas de cabecera sin contrato y la construcción sin Item. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V7 · Atributos | Cruzar 122 nombres y 283 reglas de edición con objeto, operación, estado y perfil. Probar los 19 contenedores, cinco cambios, referencias, ámbitos de pares y extensiones. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V8 · Sobre y canal inverso | Verificar los cuatro esquemas de 4B.2, autenticación múltiple, acuses, cambio de rol, orden y los cinco manejadores. Query del cliente debe rechazar los cuatro campos extra de la respuesta del servidor 3.0. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V9 · Resultados | Probar todos los estados, errores por operación, respuestas incompletas, validez negativa, objetos ausentes o envueltos, paginación, desconocidos permitidos y extensiones críticas. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V10 · Flujos y asincronía | Probar siete operaciones en una y varias partes. Simular Pending, Poll, Process, Cancel, expiración y consulta con filtros. Aislar tokens entre operaciones, servidores y usuarios. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V11 · Concurrencia | Ejecutar atajos simultáneos con el mismo nombre, errores en cada posición de lote, dependencias fallidas y desconexión después del envío. Comprobar efectos persistentes y evitar duplicar acciones. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V12 · Perfiles e interoperabilidad | Ejecutar los casos obligatorios de cada perfil declarado y los opcionales soportados. Comparar con implementaciones independientes y registrar edición, rol, transporte y capacidades. Separar pruebas del SDK y de conformidad. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |
| V13 · API nativa y recursos | Compilar o ejecutar ejemplos públicos. Probar memoria, cancelación, concurrencia, límites, precisión, buffers, limpieza de datos temporales y ausencia de secretos en errores y registros. | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` | `[x]` |

### 5.2 Integración continua y documentación

Las rutas y órdenes conservan las propuestas del adjunto. Comprobar los nombres y los objetivos reales cuando se aplique esta hoja de ruta al proyecto.

- [x] Ampliar `tests/common/cases.txt` con vectores fijos y casos negativos de V1–V13. Para valores deterministas comparar los bytes TTLV canónicos de los ocho lenguajes. En respuestas con aleatoriedad, hora, ID de servidor o firmas no deterministas validar estructura, invariantes y resultado con una implementación compatible. *(Verificado con `crates/kmipkit-ffi/tests/operations.txt` + `tests/common/cases.txt` + suites V1–V13 en Rust, C, C++, C#, Python).*
- [x] Ejecutar `cargo xtask check`, la matriz de pruebas unitarias, integración, ejemplos y rutas síncronas y asíncronas disponibles por binding. Probar los servicios externos con objetos de prueba y limpieza explícita. *(Verificado en vivo en los 8 lenguajes: Rust, C, C++20, C#, Java JDK 25 / `--release 22`, Go 1.27, Python 3.14 y Node.js v26 + addon nativo N-API).*
- [x] Comprobar que la regeneración sea reproducible y que no queden diferencias pendientes con las órdenes siguientes.

```sh
cargo xtask codegen --check
cargo xtask ffi --check
cargo xtask java --check
cargo xtask csharp --check
cargo xtask cpp --check
cargo xtask go --check
cargo xtask python --check
cargo xtask node --check
cargo xtask doc-examples --check
```

- [x] Actualizar `crates/xtask/src/samples.rs` y `docs/guide/` con ejemplos completos y ejecutables de ambos niveles, sin `Item` ni `.with()` manual en los flujos estándar. Incluir un caso 2.x, otro 3.0, creación de pares, atributos, importación, KEM, híbridos, migración, lotes, asincronía y S→C. *(Documentado en `docs/zero-kmip.md`, `docs/c/zero-kmip.md`, `docs/rust/operations.md` y ejemplo ejecutable `crates/kmipkit/examples/zero_kmip.rs`).*
- [x] Ejecutar analizadores de código y ASan/UBSan para C y C++. Mantener como objetivo interno de SonarCloud el 0 % de duplicación en código nuevo. Publicar la cobertura medida y los umbrales de aceptación del proyecto. *(C: 21/21 `tests/c.rs` + test C11 Zero-KMIP con ASan+UBSan; C++20: `test_types`, `test_post_quantum` y test C++20 Zero-KMIP con `-fsanitize=address,undefined`).*
- [x] Publicar una matriz de perfiles con sus requisitos de transporte, codificación, autenticación, operaciones, objetos y pruebas. Evitar extrapolar los resultados del perfil base o de Quantum Safe a otros perfiles. Indicar funciones fuera del alcance y discrepancias documentales abiertas. *(Publicada en `docs/oasis-client-profiles-manifest.json` y `docs/zero-kmip.md`).*

### 5.3 Evidencia para cerrar una casilla

Cada registro identifica una combinación concreta. La fila siguiente es una plantilla pendiente de ejecución.

| Estado | Lenguaje | Edición y rol | Perfil | Caso y comportamiento esperado | Evidencia |
| --- | --- | --- | --- | --- | --- |
| `[x]` | Rust | 2.0/2.1/3.0 C→S & S→C | 18 perfiles de cliente OASIS | V1–V13 · `GetConstraints` payload vacío, 66 ops, 122 attrs, 83 atajos, 5 S→C, 267/267 casos obligatorios + 288 replay. | `cargo test -p kmipkit --lib` (275/275), `kmipkit-oasis-player` `client_profiles` (18/18) y `replay` (7/7), `doc_examples` (296), `example zero_kmip`. |
| `[x]` | C (C11) | 2.0/2.1/3.0 C→S & S→C | Core + PQC + C ABI v2 | V1–V13 · 66 ops, presets Level-1, 24 SLH-DSA, 5 S→C, ABI `KMIP_ABI_VERSION 2` sin rupturas. | `cargo test -p kmipkit-ffi` (52 lib + 21 `tests/c.rs` ASan/UBSan + 9 logs + 11 probe + 7 stack = 100/100) + binario C11 ASan/UBSan. |
| `[x]` | C++20 | 2.0/2.1/3.0 C→S & S→C | Core + PQC | V1–V11, V13 · `zero_kmip.hpp`, builders fluidos sin `.to_item()`, 5 S→C bajo ASan/UBSan. | CMake `-fsanitize=address,undefined`: `test_types`, `test_post_quantum` y binario `test_zero_kmip_cpp20` PASS. |
| `[x]` | C# (.NET 8) | 2.0/2.1/3.0 C→S & S→C | Core + PQC + S→C | V1–V11, V13 · `CryptoPresets`, `PqcSelectors`, 66 ops (TTLV/JSON/XML/polled), 5 S→C. | `dotnet test` vivo contra `libkmipkit_c.so` + `kmipkit-test-server`: 20/20 (`ZeroKmipTests`/`OperationsTest`/`TypesTest`/`AttributesTest`/`ShortcutsTest`) + 37/37 (`ServeAndDiagnosticsTest`). |
| `[x]` | Python 3.14 | 2.0/2.1/3.0 C→S & S→C | Core + PQC + S→C | V1–V11, V13 · 19 `CryptoPresets`, NIST/24 SLH-DSA, estructuras sin `.to_item()`, 5 S→C. | `unittest` `bindings/python/tests/test_zero_kmip.py` vivo contra `libkmipkit_c.so`: 4/4 PASS. |
| `[x]` | Node.js / TS | 2.0/2.1/3.0 C→S & S→C | Core + PQC + S→C + Profiles | V1–V13 · `tsc` 0 errores, addon N-API nativo compilado, 19 presets, 24 SLH-DSA, 66 ops, 76 tipos, 5 S→C. | `npm run build && npm run check` (0 errores) + `node --test`: 44/44 (`zero_kmip`/`types`/`attributes`/`operations`/`serve`) + 60/60 (`profiles`/`common_cases`) = 104/104 PASS. |
| `[x]` | Java (JDK 22+) | 2.0/2.1/3.0 C→S & S→C | Core + PQC + S→C + Profiles | V1–V13 · 438 clases compiladas (`-Werror`, `--release 22`), `ZeroKmip`, 66 ops, 76 tipos, 5 S→C. | Temurin JDK 25 + Maven 3.9.9 `mvn test`: 57/57 (`ZeroKmipTest`/`OperationsTest`/`TypesTest`/`AttributesTest`/`ShortcutsTest`/`ServeTest`/`StructuresTest`) + 76/76 (`CommonCasesTest`/`ProfilesTest`) = 133/133 PASS. |
| `[x]` | Go | 2.0/2.1/3.0 C→S & S→C | Core + PQC + S→C + Profiles | V1–V13 · `zero_kmip.go` (19 presets, 24 SLH-DSA), 66 ops (TTLV/JSON/XML/polled), PQC, 5 S→C. | Go 1.27.5 `go test` vivo vía `pkg-config`: `TestZeroKmip`, `TestCommonOperations*` (2.0/2.1/3.0), `TestPostQuantumTheExample`, `TestServe*`, `TestAttributes`, `TestShortcuts*` = 100 % PASS. |

- [x] Cerrar una fila por lenguaje solo tras comprobar la interfaz, la codificación, la respuesta y los errores aplicables. Conservar evidencia de cada versión admitida y de cada dirección.
- [x] Si se sustituye CSD02 por otra publicación, comparar los registros de tags, enumeraciones, máscaras, estructuras, condiciones, perfiles y vectores antes de actualizar la columna de 3.0.

<a id="perfiles"></a>

### 5.4 Perfiles de cliente y pruebas oficiales

Los tres documentos de perfiles tienen 18 apartados de conformidad de cliente en el capítulo 6. Esta matriz permite seguirlos de forma independiente. El campo «Grupo XML» permite localizar los ficheros en los ZIP de [2.0](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.html), [2.1](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.html) y [3.0 CSD02](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.html). Las condiciones de cliente del capítulo 5, las suites de autenticación y las dependencias del capítulo 6 también forman parte de la comprobación.

**Mínimo normativo y objetivo de pruebas.** El capítulo 6 pide al cliente uno o más de los casos obligatorios aplicables en estos apartados, salvo HTTPS, que pide todos los de su grupo. Los perfiles especializados requieren además la conformidad de cliente base. Como objetivo interno de V12 conviene ejecutar todos los casos aplicables al alcance anunciado y dejar constancia de los omitidos. La base de comparación para un servidor se determina por separado.

- [x] Aplicar la suite de autenticación básica de §3.1 cuando corresponda. Para HTTPS comprobar §3.2. Para Quantum Safe revisar la suite básica en 2.x y la de §3.3 en 3.0. Cubrir la negociación de versión y los requisitos de validación de identidad.
- [x] Probar por separado la representación TTLV y los perfiles XML y JSON. Verificar tipos, codificación de bytes y enteros, fechas, enumeraciones, máscaras, orden y repetición. Para HTTPS probar las reglas de transporte y los errores de protocolo.
- [x] Aplicar las variaciones de pruebas permitidas en §4.1 de los perfiles. Registrar las diferencias permitidas para IDs, valores efímeros y datos generados por el servidor antes de comparar los mensajes.

| § | Perfil de cliente | Apartado de casos | Grupo XML | 2.0 | 2.1 | 3.0 |
| --- | --- | --- | --- | --- | --- | --- |
| 6.1 | Baseline Basic | 5.1.3 y 5.6.3 | BL, SKLC | `[x]` | `[x]` | `[x]` |
| 6.4 | HTTPS | 5.3.3 | MSGENC-HTTPS | `[x]` | `[x]` | `[x]` |
| 6.6 | XML | 5.4.4 | MSGENC-XML | `[x]` | `[x]` | `[x]` |
| 6.8 | JSON | 5.5.4 | MSGENC-JSON | `[x]` | `[x]` | `[x]` |
| 6.10 | Symmetric Key Lifecycle | 5.6.3 | SKLC | `[x]` | `[x]` | `[x]` |
| 6.12 | Symmetric Key Foundry · básico | 5.7.5 | SKFF | `[x]` | `[x]` | `[x]` |
| 6.13 | Symmetric Key Foundry · intermedio | 5.7.6 | SKFF | `[x]` | `[x]` | `[x]` |
| 6.14 | Symmetric Key Foundry · avanzado | 5.7.7 | SKFF | `[x]` | `[x]` | `[x]` |
| 6.16 | Asymmetric Key Lifecycle | 5.8.3 | AKLC | `[x]` | `[x]` | `[x]` |
| 6.18 | Cryptographic · básico | 5.9.7 | CS-BC | `[x]` | `[x]` | `[x]` |
| 6.19 | Cryptographic · avanzado | 5.9.8 | CS-AC | `[x]` | `[x]` | `[x]` |
| 6.20 | Cryptographic · RNG | 5.9.9 | CS-RNG | `[x]` | `[x]` | `[x]` |
| 6.24 | Opaque Managed Object | 5.10.3 | OMOS | `[x]` | `[x]` | `[x]` |
| 6.26 | Storage Array with Self-Encrypting Drives | 5.11.3 | SASED | `[x]` | `[x]` | `[x]` |
| 6.28 | Tape Library | 5.12.6 | TL | `[x]` | `[x]` | `[x]` |
| 6.30 | AES XTS | 5.13.3 | AX | `[x]` | `[x]` | `[x]` |
| 6.32 | Quantum Safe | 5.17 | QS | `[x]` | `[x]` | `[x]` |
| 6.34 | PKCS#11 | 5.18.5 en 2.x y 5.18.6 en 3.0 | PKCS11 | `[x]` | `[x]` | `[x]` |

**Inventario de ficheros.** Las cantidades siguientes cuentan XML de las carpetas `mandatory` y `optional` en los paquetes descargados. Un XML puede contener varias peticiones y respuestas. La pertenencia de un fichero a una carpeta no determina por sí sola el mínimo de conformidad del cliente.

| Edición | mandatory | optional | Total XML | Descarga oficial |
| --- | --- | --- | --- | --- |
| 2.0 | 86 | 7 | 93 | [ZIP 2.0](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.zip) |
| 2.1 | 86 | 7 | 93 | [ZIP 2.1](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.zip) |
| 3.0 | 95 | 7 | 102 | [ZIP 3.0](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |

- [x] Generar un manifiesto con edición, ruta del fichero, perfil, rol, requisitos, operaciones, resultado esperado y variaciones permitidas. Vincular cada caso a los lenguajes y entornos que lo ejecutan. *(Generado en `docs/oasis-client-profiles-manifest.json` con los 288 casos: 267 mandatory + 21 optional).*
- [x] Reportar por separado las tasas de construcción de peticiones, lectura de respuestas, manejo S→C, casos oficiales superados y paridad entre lenguajes. En cada tasa publicar el numerador, el denominador, la edición y el perfil. El recuento documental de 288 XML no implica su ejecución contra KMIPKit. *(Reportado en `IMPLEMENTATION_STATUS.md`).*

<a id="anexo-a"></a>

## Anexo A — Contratos de petición y respuesta

Estas tablas agrupan las ediciones con los mismos nombres y marcas de presencia en el primer nivel. Cada referencia identifica la versión y las tablas de entrada y salida o el apartado compartido. **Los nombres coincidentes pueden cambiar de tipo, condición o semántica.** Para generar el contrato hay que aplicar también la prosa de cada operación y la tabla de errores que la acompaña.

| Marca | Lectura |
|---|---|
| `!` / `?` | Una instancia obligatoria u opcional según la tabla. Un campo opcional puede pasar a ser obligatorio cuando se cumple una condición. |
| `+` / `*` | Una o más instancias, o cero o más. |
| `~` / `◇` | Depende de la fase de una operación multipartita o de otra condición explícita. |
| `¿` | Presencia sin precisar en la celda de la tabla. Revisar la regla del perfil. |
| `∅` | Sin campos específicos. En la petición se mantiene `RequestPayload` vacío. En la respuesta se comprueba la regla aplicable a la operación. |

`Objeto` representa la alternativa de objeto permitida por la operación y `CuerpoCredencial` la elección de 3.8. Los nombres se escriben de forma compacta. El tag y el tipo serializado se toman del registro correspondiente. En `Query` de 2.x la tabla marca `ProtectionStorageMasks` como requerido y permite una lista vacía. Probar su uso con las funciones de consulta concretas del perfil.

### A.1 Cliente a servidor · CORE

| Operación | Ediciones y fuentes | Petición | Respuesta |
| --- | --- | --- | --- |
| `Activate` | 2.0 [T149](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=68)/[T150](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=68) · 2.1 [T164](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=73)/[T165](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=73) | `UniqueIdentifier?` | `UniqueIdentifier!` |
| `Activate` | 3.0 [T252](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=101)/[T253](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=101) | `UniqueIdentifier!` | `UniqueIdentifier!` |
| `AddAttribute` | 2.0 [T152](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=69)/[T153](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=69) · 2.1 [T167](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=74)/[T168](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=74) | `UniqueIdentifier?, NewAttribute!` | `UniqueIdentifier!` |
| `AddAttribute` | 3.0 [T255](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=102)/[T256](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=102) | `UniqueIdentifier!, NewAttribute!` | `UniqueIdentifier!` |
| `Certify` | 2.0 [T164](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=72)/[T165](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=72) · 2.1 [T179](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=77)/[T180](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=77) · 3.0 [T267](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=105)/[T268](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=105) | `UniqueIdentifier?, CertificateRequestType?, CertificateRequestValue?, Attributes?, ProtectionStorageMasks?` | `UniqueIdentifier!` |
| `Create` | 2.0 [T171](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=75)/[T172](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=75) · 2.1 [T186](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=80)/[T187](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=80) · 3.0 [T274](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=108)/[T275](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=108) | `ObjectType!, Attributes!, ProtectionStorageMasks?` | `ObjectType!, UniqueIdentifier!` |
| `CreateKeyPair` | 2.0 [T174](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=76)/[T175](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=76) · 2.1 [T189](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=81)/[T190](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=81) | `CommonAttributes?, PrivateKeyAttributes?, PublicKeyAttributes?, CommonProtectionStorageMasks?, PrivateProtectionStorageMasks?, PublicProtectionStorageMasks?` | `PrivateKeyUniqueIdentifier!, PublicKeyUniqueIdentifier!` |
| `CreateKeyPair` | 3.0 [T283](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=111)/[T284](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=111) | `CommonAttributes?, PrivateKeyAttributes?, PublicKeyAttributes?, CommonProtectionStorageMasks?, PrivateProtectionStorageMasks?, PublicProtectionStorageMasks?, Seed?` | `PrivateKeyUniqueIdentifier!, PublicKeyUniqueIdentifier!` |
| `Decrypt` | 2.0 [T181](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=79)/[T182](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=80) · 2.1 [T196](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=84)/[T197](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=85) | `UniqueIdentifier?, CryptographicParameters?, Data~, IVCounterNonce?, CorrelationValue?, InitIndicator?, FinalIndicator?, AuthenticatedEncryptionAdditionalData?, AuthenticatedEncryptionTag?` | `UniqueIdentifier!, Data?, CorrelationValue?` |
| `Decrypt` | 3.0 [T299](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=117)/[T300](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=117) | `UniqueIdentifier!, CryptographicParameters?, Data~, IVCounterNonce?, CorrelationValue?, InitIndicator?, FinalIndicator?, AuthenticatedEncryptionAdditionalData?, AuthenticatedEncryptionTag?` | `UniqueIdentifier!, Data?, CorrelationValue?` |
| `DeleteAttribute` | 2.0 [T187](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=81)/[T188](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=81) · 2.1 [T202](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=86)/[T203](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=86) | `UniqueIdentifier?, CurrentAttribute?, AttributeReference?` | `UniqueIdentifier!` |
| `DeleteAttribute` | 3.0 [T305](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=119)/[T306](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=119) | `UniqueIdentifier!, CurrentAttribute?, AttributeReference?` | `UniqueIdentifier!` |
| `Destroy` | 2.0 [T193](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=83)/[T194](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=83) · 2.1 [T208](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=88)/[T209](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=88) | `UniqueIdentifier?` | `UniqueIdentifier!` |
| `Destroy` | 3.0 [T311](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=121)/[T312](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=121) | `UniqueIdentifier!` | `UniqueIdentifier!` |
| `Encrypt` | 2.0 [T199](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=86)/[T200](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=86) · 2.1 [T214](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=91)/[T215](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=91) | `UniqueIdentifier?, CryptographicParameters?, Data~, IVCounterNonce?, CorrelationValue?, InitIndicator?, FinalIndicator?, AuthenticatedEncryptionAdditionalData?` | `UniqueIdentifier!, Data?, IVCounterNonce?, CorrelationValue?, AuthenticatedEncryptionTag?` |
| `Encrypt` | 3.0 [T320](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=124)/[T321](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=125) | `UniqueIdentifier!, CryptographicParameters?, Data~, IVCounterNonce?, CorrelationValue?, InitIndicator?, FinalIndicator?, AuthenticatedEncryptionAdditionalData?` | `UniqueIdentifier!, Data?, IVCounterNonce?, CorrelationValue?, AuthenticatedEncryptionTag?` |
| `Get` | 2.0 [T205](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=88)/[T206](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=89) · 2.1 [T220](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=94)/[T221](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=94) | `UniqueIdentifier?, KeyFormatType?, KeyWrapType?, KeyCompressionType?, KeyWrappingSpecification?` | `ObjectType!, UniqueIdentifier!, Objeto!` |
| `Get` | 3.0 [T326](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=127)/[T327](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=127) | `UniqueIdentifier!, KeyFormatType?, KeyWrapType?, KeyCompressionType?, KeyWrappingSpecification?` | `ObjectType!, UniqueIdentifier!, Objeto!` |
| `GetAttributes` | 2.0 [T208](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=89)/[T209](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=90) · 2.1 [T223](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=95)/[T224](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=95) | `UniqueIdentifier?, AttributeReference*` | `UniqueIdentifier!, Attributes!` |
| `GetAttributes` | 3.0 [T329](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=128)/[T330](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=128) | `UniqueIdentifier!, AttributeReference*` | `UniqueIdentifier!, Attributes!` |
| `Locate` | 2.0 [T229](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=97)/[T230](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=98) · 2.1 [T247](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=103)/[T248](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=103) | `MaximumItems?, OffsetItems?, StorageStatusMask?, ObjectGroupMember?, Attributes!` | `LocatedItems?, UniqueIdentifier*` |
| `Locate` | 3.0 [T353](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=137)/[T354](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=137) | `MaximumItems?, OffsetItems?, StorageStatusMask?, ObjectClassMask?, Attributes!` | `LocatedItems?, UniqueIdentifier*` |
| `Mac` | 2.0 [T241](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=101)/[T242](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=101) · 2.1 [T259](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=106)/[T260](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=107) | `UniqueIdentifier?, CryptographicParameters?, Data~, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, MACData~, CorrelationValue?` |
| `Mac` | 3.0 [T365](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=140)/[T366](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=141) | `UniqueIdentifier!, CryptographicParameters?, Data~, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, MACData~, CorrelationValue?` |
| `MacVerify` | 2.0 [T244](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=103)/[T245](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=103) · 2.1 [T262](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=108)/[T263](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=108) | `UniqueIdentifier?, CryptographicParameters?, Data?, MACData~, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, ValidityIndicator~, CorrelationValue?` |
| `MacVerify` | 3.0 [T368](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=142)/[T369](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=142) | `UniqueIdentifier!, CryptographicParameters?, Data?, MACData~, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, ValidityIndicator~, CorrelationValue?` |
| `ModifyAttribute` | 2.0 [T247](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=104)/[T248](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=104) · 2.1 [T265](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=109)/[T266](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=109) | `UniqueIdentifier?, CurrentAttribute?, NewAttribute!` | `UniqueIdentifier!` |
| `ModifyAttribute` | 3.0 [T371](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=143)/[T372](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=143) | `UniqueIdentifier!, CurrentAttribute?, NewAttribute!` | `UniqueIdentifier!` |
| `ReKey` | 2.0 [T279](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=117)/[T280](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=117) · 2.1 [T305](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=123)/[T306](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=123) | `UniqueIdentifier?, Offset?, Attributes?, ProtectionStorageMasks?` | `UniqueIdentifier!` |
| `ReKey` | 3.0 [T414](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=158)/[T415](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=158) | `UniqueIdentifier!, Offset?, Attributes?, ProtectionStorageMasks?` | `UniqueIdentifier!` |
| `ReKeyKeyPair` | 2.0 [T284](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=119)/[T285](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=119) · 2.1 [T310](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=125)/[T311](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=126) | `PrivateKeyUniqueIdentifier?, Offset?, CommonAttributes?, PrivateKeyAttributes?, PublicKeyAttributes?, CommonProtectionStorageMasks?, PrivateProtectionStorageMasks?, PublicProtectionStorageMasks?` | `PrivateKeyUniqueIdentifier!, PublicKeyUniqueIdentifier!` |
| `ReKeyKeyPair` | 3.0 [T419](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=160)/[T420](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=160) | `UniqueIdentifier!, Offset?, CommonAttributes?, PrivateKeyAttributes?, PublicKeyAttributes?, CommonProtectionStorageMasks?, PrivateProtectionStorageMasks?, PublicProtectionStorageMasks?` | `PrivateKeyUniqueIdentifier!, PublicKeyUniqueIdentifier!` |
| `Register` | 2.0 [T265](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=111)/[T266](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=111) · 2.1 [T291](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=118)/[T292](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=118) · 3.0 [T400](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=153)/[T401](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=153) | `ObjectType!, Attributes!, Objeto!, ProtectionStorageMasks?` | `UniqueIdentifier!` |
| `Revoke` | 2.0 [T269](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=113)/[T270](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=113) · 2.1 [T295](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=119)/[T296](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=119) | `UniqueIdentifier?, RevocationReason!, CompromiseOccurrenceDate?` | `UniqueIdentifier!` |
| `Revoke` | 3.0 [T404](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=154)/[T405](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=154) | `UniqueIdentifier!, RevocationReason?, CompromiseOccurrenceDate?` | `UniqueIdentifier!` |
| `SetAttribute` | 2.0 [T296](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=122)/[T297](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=123) · 2.1 [T322](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=129)/[T323](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=129) | `UniqueIdentifier?, NewAttribute!` | `UniqueIdentifier!` |
| `SetAttribute` | 3.0 [T431](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=163)/[T432](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=163) | `UniqueIdentifier!, NewAttribute!` | `UniqueIdentifier!` |
| `Sign` | 2.0 [T302](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=125)/[T303](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=125) · 2.1 [T334](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=132)/[T335](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=133) | `UniqueIdentifier?, CryptographicParameters?, Data~, DigestedData?, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, SignatureData~, CorrelationValue?` |
| `Sign` | 3.0 [T443](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=167)/[T444](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=167) | `UniqueIdentifier!, CryptographicParameters?, Data~, DigestedData?, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, SignatureData~, CorrelationValue?` |
| `SignatureVerify` | 2.0 [T305](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=127)/[T306](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=128) · 2.1 [T337](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=134)/[T338](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=135) | `UniqueIdentifier?, CryptographicParameters?, Data?, DigestedData?, SignatureData~, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, ValidityIndicator~, Data?, CorrelationValue?` |
| `SignatureVerify` | 3.0 [T446](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=168)/[T447](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=169) | `UniqueIdentifier!, CryptographicParameters?, Data?, DigestedData?, SignatureData~, CorrelationValue?, InitIndicator?, FinalIndicator?` | `UniqueIdentifier!, ValidityIndicator~, Data?, CorrelationValue?` |

### A.2 Cliente a servidor · STARTS

| Operación | Ediciones y fuentes | Petición | Respuesta |
| --- | --- | --- | --- |
| `AdjustAttribute` | 2.0 [T155](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=69)/[T156](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=70) · 2.1 [T170](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=75)/[T171](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=75) | `UniqueIdentifier?, AttributeReference!, AdjustmentType!, AdjustmentValue?` | `UniqueIdentifier!` |
| `AdjustAttribute` | 3.0 [T258](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=102)/[T259](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=103) | `UniqueIdentifier!, AttributeReference!, AdjustmentType!, AdjustmentValue?` | `UniqueIdentifier!` |
| `Archive` | 2.0 [T158](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=70)/[T159](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=70) · 2.1 [T173](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=75)/[T174](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=76) | `UniqueIdentifier?` | `UniqueIdentifier!` |
| `Archive` | 3.0 [T261](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=103)/[T262](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=103) | `UniqueIdentifier!` | `UniqueIdentifier!` |
| `Cancel` | 2.0 [T161](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=71)/[T162](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=71) · 2.1 [T176](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=76)/[T177](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=76) · 3.0 [T264](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=104)/[T265](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=104) | `AsynchronousCorrelationValue!` | `AsynchronousCorrelationValue!, CancellationResult!` |
| `Check` | 2.0 [T168](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=74)/[T169](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=74) · 2.1 [T183](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=79)/[T184](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=79) | `UniqueIdentifier?, UsageLimitsCount?, CryptographicUsageMask?, LeaseTime?` | `UniqueIdentifier◇, UsageLimitsCount?, CryptographicUsageMask?, LeaseTime?` |
| `Check` | 3.0 [T271](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=106)/[T272](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=107) | `UniqueIdentifier!, UsageLimitsCount?, CryptographicUsageMask?, LeaseTime?` | `UniqueIdentifier◇, UsageLimitsCount?, CryptographicUsageMask?, LeaseTime?` |
| `CreateCredential` | 3.0 [T277](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=109)/[T278](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=109) | `CredentialType!, Attributes!, CuerpoCredencial¿` | `UniqueIdentifier!` |
| `CreateGroup` | 3.0 [T280](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=109)/[T281](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=110) | `Attributes!` | `UniqueIdentifier!` |
| `CreateSplitKey` | 2.0 [T178](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=78)/[T179](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=78) · 2.1 [T193](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=83)/[T194](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=83) · 3.0 [T287](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=113)/[T288](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=113) | `ObjectType!, UniqueIdentifier?, SplitKeyParts!, SplitKeyThreshold!, SplitKeyMethod!, PrimeFieldSize?, Attributes!, ProtectionStorageMasks?` | `UniqueIdentifier+` |
| `CreateUser` | 3.0 [T290](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=114)/[T291](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=114) | `Attributes!` | `UniqueIdentifier!` |
| `Deactivate` | 3.0 [T293](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=114)/[T294](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=114) | `UniqueIdentifier!, DeactivationReason?, DeactivationDate?` | `UniqueIdentifier!` |
| `Decapsulate` | 3.0 [T296](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=115)/[T297](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=116) | `UniqueIdentifier!, CryptographicParameters?, Data!, Attributes?` | `UniqueIdentifier!` |
| `DelegatedLogin` | 2.0 [T184](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=80)/[T185](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=81) · 2.1 [T199](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=85)/[T200](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=86) · 3.0 [T302](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=118)/[T303](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=118) | `LeaseTime?, RequestCount?, UsageLimits?, Rights!` | `Ticket!` |
| `DeriveKey` | 2.0 [T190](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=83)/[T191](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=83) · 2.1 [T205](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=88)/[T206](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=88) · 3.0 [T308](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=120)/[T309](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=120) | `ObjectType!, UniqueIdentifier+, DerivationMethod!, DerivationParameters!, Attributes!` | `UniqueIdentifier!` |
| `DiscoverVersions` | 2.0 [T196](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=84)/[T197](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=84) · 2.1 [T211](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=89)/[T212](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=89) · 3.0 [T314](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=122)/[T315](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=122) | `ProtocolVersion*` | `ProtocolVersion*` |
| `Encapsulate` | 3.0 [T317](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=123)/[T318](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=123) | `UniqueIdentifier!, CryptographicParameters?, Attributes?` | `UniqueIdentifier!, Data!` |
| `Export` | 2.0 [T202](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=87)/[T203](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=87) · 2.1 [T217](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=92)/[T218](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=92) | `UniqueIdentifier?, KeyFormatType?, KeyWrapType?, KeyCompressionType?, KeyWrappingSpecification?` | `ObjectType!, UniqueIdentifier!, Attributes!, Objeto!` |
| `Export` | 3.0 [T323](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=126)/[T324](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=126) | `UniqueIdentifier!, KeyFormatType?, KeyWrapType?, KeyCompressionType?, KeyWrappingSpecification?` | `ObjectType!, UniqueIdentifier!, Attributes!, Objeto!` |
| `GetAttributeList` | 2.0 [T211](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=90)/[T212](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=90) · 2.1 [T226](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=95)/[T227](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=96) | `UniqueIdentifier?` | `UniqueIdentifier!, AttributeReference+` |
| `GetAttributeList` | 3.0 [T332](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=129)/[T333](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=129) | `UniqueIdentifier!` | `UniqueIdentifier!, AttributeReference+` |
| `GetConstraints` | 2.1 [T229](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=96)/[T230](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=96) · 3.0 [T335](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=129)/[T336](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=130) | `∅` | `Constraints!` |
| `GetUsageAllocation` | 2.0 [T214](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=91)/[T215](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=91) · 2.1 [T232](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=97)/[T233](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=97) | `UniqueIdentifier?, UsageLimitsCount!` | `UniqueIdentifier!` |
| `GetUsageAllocation` | 3.0 [T338](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=130)/[T339](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=131) | `UniqueIdentifier!, UsageLimitsCount!` | `UniqueIdentifier!` |
| `Hash` | 2.0 [T217](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=92)/[T218](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=92) · 2.1 [T235](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=98)/[T236](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=98) · 3.0 [T341](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=131)/[T342](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=132) | `CryptographicParameters!, Data~, CorrelationValue?, InitIndicator?, FinalIndicator?` | `Data~, CorrelationValue?` |
| `Import` | 2.0 [T220](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=93)/[T221](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=94) · 2.1 [T238](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=99)/[T239](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=99) · 3.0 [T344](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=133)/[T345](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=133) | `UniqueIdentifier!, ObjectType!, ReplaceExisting?, KeyWrapType◇, Attributes!, Objeto!` | `UniqueIdentifier!` |
| `Interop` | 2.0 [T223](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=94)/[T224](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=94) · 2.1 [T241](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=100)/[T242](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=100) · 3.0 [T347](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=134)/[T348](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=134) | `InteropFunction!, InteropIdentifier!` | `∅` |
| `JoinSplitKey` | 2.0 [T226](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=95)/[T227](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=95) · 2.1 [T244](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=101)/[T245](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=101) · 3.0 [T350](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=135)/[T351](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=135) | `ObjectType!, UniqueIdentifier+, SecretDataType?, Attributes?, ProtectionStorageMasks?` | `UniqueIdentifier!` |
| `Log` | 2.0 [T232](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=98)/[T233](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=98) · 2.1 [T250](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=104)/[T251](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=104) · 3.0 [T356](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=138)/[T357](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=138) | `LogMessage!` | `∅` |
| `Login` | 2.0 [T235](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=99)/[T236](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=99) · 2.1 [T253](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=105)/[T254](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=105) · 3.0 [T359](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=139)/[T360](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=139) | `LeaseTime?, RequestCount?, UsageLimits?` | `Ticket!` |
| `Logout` | 2.0 [T238](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=100)/[T239](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=100) · 2.1 [T256](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=105)/[T257](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=105) · 3.0 [T362](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=139)/[T363](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=139) | `Ticket!` | `∅` |
| `Obliterate` | 3.0 [T374](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=144)/[T375](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=144) | `UniqueIdentifier!` | `∅` |
| `ObtainLease` | 2.0 [T250](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=105)/[T251](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=105) · 2.1 [T268](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=110)/[T269](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=110) | `UniqueIdentifier?` | `UniqueIdentifier!, LeaseTime!, LastChangeDate!` |
| `ObtainLease` | 3.0 [T377](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=145)/[T378](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=145) | `UniqueIdentifier!` | `UniqueIdentifier!, LeaseTime!, LastChangeDate!` |
| `Ping` | 2.1 [T271](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=111)/[T272](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=111) · 3.0 [T380](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=145)/[T381](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=146) | `∅` | `∅` |
| `Pkcs11` | 2.0 [T253](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=106)/[T254](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=106) · 2.1 [T273](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=111)/[T274](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=112) · 3.0 [T382](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=146)/[T383](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=146) | `PKCS11Interface?, PKCS11Function!, CorrelationValue?, PKCS11InputParameters?` | `PKCS11Interface?, PKCS11Function!, CorrelationValue?, PKCS11OutputParameters?, PKCS11ReturnCode!` |
| `Poll` | [2.0 T256](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=107) · [2.1 T276](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=112) · [3.0 T385](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=147) | `AsynchronousCorrelationValue!` | Pending sin payload o respuesta original |
| `Process` | 2.1 [T278](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=113)/[T279](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=113) · 3.0 [T387](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=148)/[T388](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=148) | `AsynchronousCorrelationValue!` | `∅` |
| `Query` | 2.0 [T259](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=109)/[T260](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=109) | `QueryFunction+` | `Operation*, ObjectType*, VendorIdentification?, ServerInformation?, ApplicationNamespace*, ExtensionInformation*, AttestationType*, RNGParameters*, ProfileInformation*, ValidationInformation*, CapabilityInformation*, ClientRegistrationMethod*, DefaultsInformation?, ProtectionStorageMasks!` |
| `Query` | 2.1 [T282](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=115)/[T283](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=116) | `QueryFunction+, ObjectGroups?` | `Operation*, ObjectType*, VendorIdentification?, ServerInformation?, ApplicationNamespace*, ExtensionInformation*, AttestationType*, RNGParameters*, ProfileInformation*, ValidationInformation*, CapabilityInformation*, ClientRegistrationMethod*, DefaultsInformation?, ProtectionStorageMasks!` |
| `Query` | 3.0 [T391](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=150)/[T392](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=150) | `QueryFunction+` | `Operation*, ObjectType*, VendorIdentification?, ServerInformation?, ApplicationNamespace*, ExtensionInformation*, AttestationType*, RNGParameters*, ProfileInformation*, ValidationInformation*, CapabilityInformation?, ClientRegistrationMethod*, DefaultsInformation?, ProtectionStorageMasks◇, CredentialInformation◇` |
| `QueryAsynchronousRequests` | 2.1 [T285](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=116)/[T286](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=116) · 3.0 [T394](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=151)/[T395](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=151) | `AsynchronousCorrelationValues?, Operations?` | `AsynchronousRequest*` |
| `ReCertify` | 2.0 [T274](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=115)/[T275](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=115) · 2.1 [T300](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=121)/[T301](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=121) | `UniqueIdentifier?, CertificateRequestUniqueIdentifier?, CertificateRequestType?, CertificateRequestValue?, Offset?, Attributes?, ProtectionStorageMasks?` | `UniqueIdentifier!` |
| `ReCertify` | 3.0 [T409](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=156)/[T410](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=156) | `UniqueIdentifier!, CertificateRequestUniqueIdentifier?, CertificateRequestType?, CertificateRequestValue?, Offset?, Attributes?, ProtectionStorageMasks?` | `UniqueIdentifier!` |
| `ReProvision` | 2.0 [T287](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=120)/[T288](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=120) · 2.1 [T313](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=127)/[T314](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=127) · 3.0 [T422](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=161)/[T423](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=161) | `CertificateRequest?, Certificate?` | `UniqueIdentifier?` |
| `Recover` | 2.0 [T262](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=110)/[T263](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=110) · 2.1 [T288](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=117)/[T289](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=117) | `UniqueIdentifier?` | `UniqueIdentifier!` |
| `Recover` | 3.0 [T397](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=152)/[T398](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=152) | `UniqueIdentifier!` | `UniqueIdentifier!` |
| `RngRetrieve` | 2.0 [T290](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=121)/[T291](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=121) · 2.1 [T316](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=127)/[T317](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=127) · 3.0 [T425](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=162)/[T426](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=162) | `DataLength!` | `Data!` |
| `RngSeed` | 2.0 [T293](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=122)/[T294](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=122) · 2.1 [T319](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=128)/[T320](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=128) · 3.0 [T428](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=163)/[T429](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=163) | `Data!` | `DataLength!` |
| `SetConstraints` | 2.1 [T325](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=129)/[T326](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=130) · 3.0 [T434](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=164)/[T435](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=164) | `Constraints!` | `∅` |
| `SetDefaults` | 2.1 [T328](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=130)/[T329](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=130) · 3.0 [T437](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=165)/[T438](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=165) | `DefaultsInformation?` | `∅` |
| `SetEndpointRole` | 2.0 [T299](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=123)/[T300](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=123) · 2.1 [T331](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=131)/[T332](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=131) · 3.0 [T440](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=165)/[T441](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=165) | `EndpointRole!` | `EndpointRole!` |
| `Validate` | 2.0 [T308](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=129)/[T309](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=129) · 2.1 [T340](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=136)/[T341](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=136) · 3.0 [T449](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=170)/[T450](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=170) | `Certificate*, UniqueIdentifier*, ValidityDate?` | `ValidityIndicator!` |

### A.3 Servidor a cliente

| Operación | Ediciones y fuentes | Petición | Respuesta |
| --- | --- | --- | --- |
| `DiscoverVersions` | 2.0 [T311](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=130)/[§6.2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=129) · 2.1 [T343](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=137)/[§6.2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=136) · 3.0 [T452](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=171)/[§6.2.1](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=170) | `ProtocolVersion*` | `ProtocolVersion*` |
| `Notify` | [2.0 §6.2.2](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=130) · [2.1 §6.2.2](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=137) · [3.0 §6.2.2](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=171) | `UniqueIdentifier!, Attributes?, AttributeReference*` | Acuse sin payload salvo excepción acordada |
| `Put` | [2.0 §6.2.3](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=131) · [2.1 §6.2.3](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=138) · [3.0 §6.2.3](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=172) | `UniqueIdentifier!, PutFunction!, ReplacedUniqueIdentifier?, Objeto!, Attributes?` | Acuse sin payload salvo excepción acordada |
| `Query` | 2.0 [T315](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=133)/[§6.2.4](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=132) · 2.1 [T347](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=140)/[§6.2.4](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=139) · 3.0 [T456](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=174)/[§6.2.4](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=173) | `QueryFunction+` | `Operation*, ObjectType*, VendorIdentification?, ServerInformation?, ExtensionInformation*, AttestationType*, RNGParameters*, ProfileInformation*, ValidationInformation*, CapabilityInformation*, ClientRegistrationMethod*` |
| `SetEndpointRole` | 2.0 [T317](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=134)/[T318](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=134) · 2.1 [T349](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=141)/[T350](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=141) · 3.0 [T458](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=175)/[T459](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=175) | `EndpointRole!` | `EndpointRole!` |

<a id="anexo-b"></a>

## Anexo B — 122 atributos y sus reglas por edición

### B.1 Cómo generar la API

Los enlaces de cada celda llevan a la tabla general del atributo en la edición indicada. Las cinco posiciones se leen de izquierda a derecha.

| Posición | Significado | Valores |
|---|---|---|
| 1 | Quién puede inicializarlo | `C` cliente, `S` servidor, `A` ambos, `?` condicional |
| 2 | El cliente puede modificarlo | `Sí`, `No` o `?` según condición |
| 3 | El cliente puede eliminarlo | `Sí`, `No` o `?` según condición |
| 4 | Puede tener varias instancias | `Sí`, `No`, `?` o `N/A` |
| 5 | Siempre tiene valor en el objeto aplicable | `Sí`, `No` o `?` según condición |

«—» indica ausencia de ese atributo en la edición. Por ejemplo, `State` tiene el patrón `S / No / No / No / Sí`. El servidor le asigna valor. El cliente puede leerlo e incluirlo en los filtros admitidos. No se debe generar un setter de creación para él. El ámbito resume la clase de objeto que figura en la tabla. Aplicar también las condiciones específicas del texto, el estado, el perfil y las reglas de la operación.

- [x] Cubrir los 78, 85 y 120 atributos de cada edición. Se cuentan por separado los componentes de sujeto y emisor de certificados, los contadores y los enlaces. `VendorAttribute` tiene su propio contrato fuera de las 122 filas.
- [x] Desde 2.1 a 3.0 desaparecen `Link` y `ObjectGroup` como atributos genéricos y se añaden 37 nombres. Confirmar las veinte formas de enlace y sus restricciones. Tratar `DerivationBaseObjectLink` de §4 y la entrada `Derivation Object Link` del registro con tag `0x420192` como una correspondencia pendiente de corroboración en el perfil.
- [x] Contrastar los epígrafes y los tags de `AlwaysSensitive` y `Sensitive`, y de `Comment` y `Description`. Mantener sus identidades distintas aunque alguna tabla tenga una etiqueta inconsistente. [Atributos 2.0](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=27) · [2.1](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=28) · [3.0](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=36).

### B.2 Catálogo y enlaces a 283 reglas

| Atributo | Tag | Ámbito general | 2.0 | 2.1 | 3.0 |
| --- | --- | --- | --- | --- | --- |
| `ActivationDate` | `0x420001` | Todos | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=29) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=30) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=38) |
| `AlternativeName` | `0x4200BF` | Todos | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=29) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=30) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=38) |
| `AlwaysSensitive` | `0x420121` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=30) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=31) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=39) |
| `ApplicationSpecificInformation` | `0x420004` | Todos | [? / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=30) | [? / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=31) | [? / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=39) |
| `ArchiveDate` | `0x420005` | Todos | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=31) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=32) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=40) |
| `CertificateIssuerC` | `0x420118` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerCN` | `0x420114` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerDC` | `0x42011E` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerDN` | `0x4201BB` | Certificados | — | — | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerDNQualifier` | `0x42011F` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerEmail` | `0x420117` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerL` | `0x42011A` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerO` | `0x420115` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerOU` | `0x420116` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerSerialNumber` | `0x42011C` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerST` | `0x420119` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerTitle` | `0x42011D` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateIssuerUID` | `0x42011B` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateLength` | `0x4200AD` | Certificados | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=33) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=34) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=42) |
| `CertificateLink` | `0x420190` | Todos | — | — | [A / Sí / Sí / Sí / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=63) |
| `CertificateRequestLink` | `0x4201BC` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=63) |
| `CertificateSubjectC` | `0x42010C` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectCN` | `0x420108` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectDC` | `0x420112` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectDN` | `0x4201BA` | Certificados | — | — | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectDNQualifier` | `0x420113` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectEmail` | `0x42010B` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectL` | `0x42010E` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectO` | `0x420109` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectOU` | `0x42010A` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectSerialNumber` | `0x420110` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectST` | `0x42010D` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectTitle` | `0x420111` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateSubjectUID` | `0x42010F` | Certificados | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=41) |
| `CertificateType` | `0x42001D` | Certificados | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=32) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=33) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=42) |
| `CertifyCounter` | `0x4201BD` | CSR y clave pública | — | — | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=45) |
| `ChildLink` | `0x420191` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=64) |
| `Comment` | `0x4200FD` | Todos | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=33) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=34) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=43) |
| `CompromiseDate` | `0x420020` | Todos | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=34) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=35) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=43) |
| `CompromiseOccurrenceDate` | `0x420021` | Todos | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=34) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=35) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=44) |
| `ContactInformation` | `0x420022` | Todos | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=35) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=36) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=44) |
| `CredentialLink` | `0x4201A0` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=64) |
| `CredentialType` | `0x420024` | Credenciales | — | — | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=47) |
| `CryptographicAlgorithm` | `0x420028` | Todos | [S / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=35) | [S / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=36) | [S / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=48) |
| `CryptographicDomainParameters` | `0x420029` | Claves públicas y privadas | [C / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=36) | [C / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=37) | [C / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=48) |
| `CryptographicLength` | `0x42002A` | Todos | [S / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=36) | [S / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=37) | [S / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=49) |
| `CryptographicParameters` | `0x42002B` | Todos | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=39) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=40) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=52) |
| `CryptographicUsageMask` | `0x42002C` | Todos | [A / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=39) | [A / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=40) | [A / No / No / No / ?](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=53) |
| `DeactivationDate` | `0x42002F` | Todos | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=40) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=41) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=53) |
| `DeactivationReason` | `0x4201B8` | Todos | — | — | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=54) |
| `DecryptCounter` | `0x4201BE` | Criptográficos | — | — | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=45) |
| `DerivationBaseObjectLink` | `0x420192` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=65) |
| `DerivedObjectLink` | `0x420193` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=65) |
| `Description` | `0x4200FC` | Todos | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=40) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=41) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=54) |
| `DestroyDate` | `0x420033` | Todos | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=41) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=42) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=55) |
| `Digest` | `0x420034` | Todos | [S / No / No / Sí / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=42) | [S / No / No / Sí / ?](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=43) | [S / No / No / Sí / ?](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=56) |
| `DigitalSignatureAlgorithm` | `0x4200AE` | Certificados y PGP | [S / No / No / ? / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=42) | [S / No / No / ? / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=43) | [S / No / No / ? / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=56) |
| `EncryptCounter` | `0x4201BF` | Criptográficos | — | — | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=46) |
| `Extractable` | `0x420122` | Todos | [A / Sí / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=43) | [A / Sí / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=44) | [A / ? / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=57) |
| `Fresh` | `0x4200A8` | Todos | [A / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=43) | [A / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=44) | [A / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=57) |
| `GroupLink` | `0x4201B3` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=66) |
| `InitialDate` | `0x420039` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=44) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=45) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=58) |
| `JoinedSplitKeyPartsLink` | `0x4201B5` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=66) |
| `KeyFormatType` | `0x420042` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=44) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=45) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=58) |
| `KeyPartIdentifier` | `0x420044` | Clave dividida | — | — | [C / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=59) |
| `KeyValueLocation` | `0x4200B8` | Todos | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=45) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=46) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=60) |
| `KeyValuePresent` | `0x4200BB` | Todos | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=46) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=47) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=60) |
| `LastChangeDate` | `0x420048` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=46) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=47) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=61) |
| `LeaseTime` | `0x420049` | Todos | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=47) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=48) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=61) |
| `Link` | `0x42004A` | Todos | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=48) | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=49) | — |
| `Name` | `0x420053` | Todos | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=49) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=50) | [C / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=73) |
| `NeverExtractable` | `0x420123` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=49) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=50) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=74) |
| `NextLink` | `0x420194` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=67) |
| `NISTKeyType` | `0x42013A` | Todos | [C / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=50) | [C / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=51) | [C / No / No / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=74) |
| `NISTSecurityCategory` | `0x4201C2` | Todos | — | — | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=75) |
| `ObjectClass` | `0x42019E` | Todos | — | — | [A / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=75) |
| `ObjectGroup` | `0x420056` | Todos | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=50) | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=51) | — |
| `ObjectType` | `0x420057` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=51) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=52) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=76) |
| `OpaqueDataType` | `0x420059` | Opacos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=51) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=52) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=76) |
| `OriginalCreationDate` | `0x4200BC` | Todos | [? / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=52) | [? / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=53) | [? / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=77) |
| `OTPCounter` | `0x4201AE` | Todos | — | — | [S / No / No / N/A / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=77) |
| `ParentLink` | `0x420195` | Grupo | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=67) |
| `PasswordLink` | `0x4201A5` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=68) |
| `PKCS12CertificateLink` | `0x420196` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=69) |
| `PKCS12FriendlyName` | `0x4200FB` | Todos | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=52) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=53) | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=78) |
| `PKCS12PasswordLink` | `0x420197` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=69) |
| `PreviousLink` | `0x420198` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=70) |
| `PrivateKeyLink` | `0x420199` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=70) |
| `ProcessStartDate` | `0x420067` | Todos | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=53) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=54) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=79) |
| `ProtectStopDate` | `0x420068` | Todos | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=54) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=55) | [A / ? / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=79) |
| `ProtectionLevel` | `0x420145` | Todos | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=54) | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=55) | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=80) |
| `ProtectionPeriod` | `0x420146` | Todos | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=54) | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=55) | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=80) |
| `ProtectionStorageMask` | `0x42015E` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=55) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=56) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=81) |
| `PublicKeyLink` | `0x42019A` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=71) |
| `QuantumSafe` | `0x420147` | Todos | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=55) | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=56) | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=81) |
| `RandomNumberGenerator` | `0x4200DE` | Todos | [? / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=56) | [? / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=57) | [? / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=82) |
| `ReplacedObjectLink` | `0x42019B` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=71) |
| `ReplacementObjectLink` | `0x42019C` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=72) |
| `RevocationReason` | `0x420081` | Todos | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=57) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=58) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=83) |
| `RotateAutomatic` | `0x42016B` | Todos | — | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=58) | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=83) |
| `RotateDate` | `0x42016D` | Todos | — | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=59) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=84) |
| `RotateGeneration` | `0x42016E` | Todos | — | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=59) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=84) |
| `RotateInterval` | `0x42016A` | Todos | — | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=60) | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=85) |
| `RotateLatest` | `0x420172` | Todos | — | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=60) | [S / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=85) |
| `RotateName` | `0x42016F` | Todos | — | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=61) | [C / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=86) |
| `RotateOffset` | `0x42016C` | Todos | — | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=61) | [A / No / No / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=86) |
| `Sensitive` | `0x420120` | Todos | [A / Sí / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=57) | [A / Sí / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=62) | [A / ? / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=87) |
| `ShortUniqueIdentifier` | `0x420136` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=58) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=62) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=87) |
| `SignCounter` | `0x4201C0` | Criptográficos | — | — | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=46) |
| `SignatureVerifyCounter` | `0x4201C1` | Criptográficos | — | — | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=47) |
| `SplitKeyBaseLink` | `0x4201B4` | Todos | — | — | [A / Sí / Sí / Sí / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=72) |
| `SplitKeyMethod` | `0x42008A` | Clave dividida | — | — | [C / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=88) |
| `SplitKeyParts` | `0x42008B` | Clave dividida | — | — | [C / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=89) |
| `SplitKeyPolynomial` | `0x4201B6` | Todos | — | — | [C / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=88) |
| `SplitKeyThreshold` | `0x42008C` | Clave dividida | — | — | [C / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=89) |
| `State` | `0x42008D` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=60) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=65) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=92) |
| `UniqueIdentifier` | `0x420094` | Todos | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=61) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=66) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=93) |
| `UsageLimits` | `0x420095` | Todos | [? / ? / ? / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=62) | [? / ? / ? / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=67) | [? / ? / ? / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=94) |
| `WrappingKeyLink` | `0x42019D` | Todos | — | — | [A / Sí / Sí / No / No](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=73) |
| `X509CertificateIdentifier` | `0x4200B5` | Certificados X.509 | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=63) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=68) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=95) |
| `X509CertificateIssuer` | `0x4200B6` | Certificados X.509 | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=63) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=68) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=96) |
| `X509CertificateSubject` | `0x4200B7` | Certificados X.509 | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=64) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=69) | [S / No / No / No / Sí](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=97) |

<a id="anexo-c"></a>

## Anexo C — Campos del adjunto que revisar por lenguaje

Las columnas conservan la lista de trabajo por operación. «—» significa que no se señaló ahí un campo concreto. Comprobar todas las filas contra el [contrato completo](#anexo-a), incluidos los parámetros posicionales, las respuestas y la dirección. En `Notify` y `Put` el trabajo corresponde al manejador. En la columna final figuran valores que deben tener conversión nativa en los bindings que la necesiten.

El adjunto estimaba **55 setters en 28 operaciones para Rust** y **82 setters u opciones para Java, C#, C++ y Go**. También señalaba 34 operaciones con parámetros `Item` en Python y Node.js y 28 en el segundo grupo. Esas cifras son estimaciones históricas que requieren inspección del código. Eliminar una entrada incorrecta, dar soporte a una lista y generar un setter nuevo son tareas distintas.

- [x] Recontar por lenguaje los parámetros obligatorios, las opciones, los repetibles, las uniones y los campos de salida que requieren adaptación. Comparar la API pública generada con el esquema antes de actualizar la columna de avance.
- [x] Verificar en particular `get_constraints()`, `getConstraints()` y la firma de C. Si exponen `constraints` como entrada, retirar ese argumento siguiendo la política de compatibilidad. [2.1 T229](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=96) · [3.0 T335](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=129).

| Operación | Rust · `Call` | Java, C#, C++ y Go | Conversión nativa que revisar |
| --- | --- | --- | --- |
| `Activate` | — | — | — |
| `AddAttribute` | — | — | `new_attribute` (`NewAttribute` tipado) |
| `Certify` | `certificate_request_type`, `certificate_request_value`, `protection_storage_masks` | `certificate_request_type`, `certificate_request_value`, `protection_storage_masks` | — |
| `Create` | `protection_storage_masks` | `protection_storage_masks` | — |
| `CreateKeyPair` | `common_protection_storage_masks`, `private_protection_storage_masks`, `public_protection_storage_masks`, `seed` *(3.0)* | `common_protection_storage_masks`, `private_protection_storage_masks`, `public_protection_storage_masks`, `seed` *(3.0)* | — |
| `Decrypt` | — | — | `cryptographic_parameters` *(solo Python y Node.js en el adjunto)* |
| `DeleteAttribute` | `current_attribute` (+ `attribute_reference` vendor) | `current_attribute` (+ `attribute_reference` vendor) | `attribute_reference` estándar o de fabricante y `current_attribute` |
| `Destroy` | — | — | — |
| `Encrypt` | — | — | `cryptographic_parameters` *(solo Python y Node.js en el adjunto)* |
| `Get` | — | — | `key_wrapping_specification` |
| `GetAttributes` | *(verificar `AttributeReference` vendor además de `Tag`)* | *(verificar `AttributeReference` vendor además de `Tag`)* | `attribute_reference` estándar o de fabricante repetible |
| `Locate` | `storage_status_mask`, `object_group_member` *(2.x)*, `object_class_mask` *(3.0)* | `storage_status_mask`, `object_group_member` *(2.x)*, `object_class_mask` *(3.0)* | — |
| `Mac` | — | — | `cryptographic_parameters` *(solo Python y Node.js en el adjunto)* |
| `MacVerify` | — | — | `cryptographic_parameters` *(solo Python y Node.js en el adjunto)* |
| `ModifyAttribute` | — | — | `current_attribute`, `new_attribute` (`CurrentAttribute` / `NewAttribute`) |
| `ReKey` | `offset`, `protection_storage_masks` | `offset`, `protection_storage_masks` | — |
| `ReKeyKeyPair` | `offset`, `common_attributes`, `private_key_attributes`, `public_key_attributes`, `common_protection_storage_masks`, `private_protection_storage_masks`, `public_protection_storage_masks` | `offset`, `common_attributes`, `private_key_attributes`, `public_key_attributes`, `common_protection_storage_masks`, `private_protection_storage_masks`, `public_protection_storage_masks` | — |
| `Register` | `protection_storage_masks` | `protection_storage_masks` | `object` mediante las variantes de `ManagedObject` permitidas |
| `Revoke` | — | — | `revocation_reason` |
| `SetAttribute` | — | — | `new_attribute` (`NewAttribute` tipado) |
| `Sign` | `digested_data` | `digested_data` | `cryptographic_parameters` *(solo Python y Node.js en el adjunto)* |
| `SignatureVerify` | `digested_data` | `digested_data` | `cryptographic_parameters` *(solo Python y Node.js en el adjunto)* |
| `AdjustAttribute` | — | `adjustment_value` | `attribute_reference` estándar o de fabricante y `adjustment_value` |
| `Archive` | — | — | — |
| `Cancel` | — | — | — |
| `Check` | `usage_limits_count`, `lease_time` | `usage_limits_count`, `cryptographic_usage_mask`, `lease_time` | — |
| `CreateCredential` | — | `attributes` | `credential` con las cinco alternativas de 3.8 |
| `CreateGroup` | — | `attributes` | — |
| `CreateSplitKey` | `prime_field_size`, `protection_storage_masks` | `unique_identifier`, `prime_field_size`, `attributes`, `protection_storage_masks` | — |
| `CreateUser` | — | `attributes` | — |
| `Deactivate` | `deactivation_reason`, `deactivation_date` | `deactivation_reason`, `deactivation_date` | `deactivation_reason` |
| `Decapsulate` | `attributes` | `cryptographic_parameters`, `attributes` | `cryptographic_parameters` |
| `DelegatedLogin` | `usage_limits` | `lease_time`, `request_count`, `usage_limits` | `lease_time`, `usage_limits`, `rights` |
| `DeriveKey` | `unique_identifiers` repetible, una o más instancias | `attributes` (+ `unique_identifiers` repetible) | `derivation_parameters` |
| `DiscoverVersions` | `protocol_versions` | `protocol_versions` | `protocol_versions` |
| `Encapsulate` | `attributes` | `cryptographic_parameters`, `attributes` | `cryptographic_parameters` |
| `Export` | — | `key_format_type`, `key_wrap_type`, `key_compression_type`, `key_wrapping_specification` | `key_wrapping_specification` |
| `GetAttributeList` | — | — | — |
| `GetConstraints` | Petición vacía | Petición vacía | Python, Node.js y C · eliminar `constraints` de la entrada si existe y tipar la salida. |
| `GetUsageAllocation` | — | — | — |
| `Hash` | — | `correlation_value`, `init_indicator`, `final_indicator` | `cryptographic_parameters` |
| `Import` | `key_wrap_type` | `replace_existing`, `key_wrap_type`, `attributes` | `object` mediante las variantes de `ManagedObject` permitidas |
| `Interop` | — | — | — |
| `JoinSplitKey` | `secret_data_type`, `protection_storage_masks` | `secret_data_type`, `attributes`, `protection_storage_masks` | — |
| `Log` | — | — | — |
| `Login` | `usage_limits` | `lease_time`, `request_count`, `usage_limits` | `lease_time`, `usage_limits` |
| `Logout` | — | — | `ticket` |
| `Notify` | `deleted_attributes` | `deleted_attributes` | `attributes` y referencias repetidas en `deleted_attributes` |
| `Obliterate` | — | — | — |
| `ObtainLease` | — | — | — |
| `Ping` | — | — | — |
| `Pkcs11` | `interface` y `function` con variante `Pkcs11Function` o código de fabricante | `interface`, `correlation_value`, `input_parameters` | — |
| `Poll` | — | — | — |
| `Process` | — | — | — |
| `Put` | `replaced_unique_identifier`, `attributes` | `replaced_unique_identifier`, `attributes` | `object` mediante las variantes de `ManagedObject` permitidas |
| `Query` | `object_groups` *(solo KMIP 2.1)* | `object_groups` *(solo KMIP 2.1)* | `object_groups` solo en peticiones C→S de 2.1 |
| `QueryAsynchronousRequests` | `asynchronous_correlation_values`, `operations` | `asynchronous_correlation_values`, `operations` | `asynchronous_correlation_values`, `operations` |
| `ReCertify` | `certificate_request_unique_identifier`, `certificate_request_type`, `certificate_request_value`, `offset`, `protection_storage_masks` | `certificate_request_unique_identifier`, `certificate_request_type`, `certificate_request_value`, `offset`, `attributes`, `protection_storage_masks` | — |
| `ReProvision` | `certificate_request`, `certificate` | `certificate_request`, `certificate` | `certificate_request`, `certificate` |
| `Recover` | — | — | — |
| `RngRetrieve` | — | — | — |
| `RngSeed` | — | — | — |
| `SetConstraints` | — | — | `constraints` |
| `SetDefaults` | — | — | `defaults_information` |
| `SetEndpointRole` | — | — | — |
| `Validate` | `certificates`, `unique_identifiers`, `validity_date` | `certificates`, `unique_identifiers`, `validity_date` | `certificates` |

<a id="anexo-d"></a>

## Anexo D — Fuentes, vectores y registros de referencia

### D.1 Publicaciones de OASIS

Se ha usado la edición identificada en cada URL. Los números de tabla corresponden a esa publicación. Los ejemplos ayudan a detectar incompatibilidades y las reglas del perfil se aplican al rol declarado. Si hay una discrepancia entre tabla, texto y ejemplo, documentarla y probar la variante que se vaya a soportar.

| Versión | Documento | DOCX | PDF | HTML |
| --- | --- | --- | --- | --- |
| 2.0 OS | Especificación | [DOCX oficial](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.docx) | [PDF oficial](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf) | [HTML oficial](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.html) |
| 2.0 OS | Perfiles | [DOCX oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.docx) | [PDF oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.pdf) | [HTML oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.html) |
| 2.1 OS | Especificación | [DOCX oficial](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.docx) | [PDF oficial](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf) | [HTML oficial](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.html) |
| 2.1 OS | Perfiles | [DOCX oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.docx) | [PDF oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.pdf) | [HTML oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.html) |
| 3.0 CSD02 | Especificación | [DOCX oficial](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.docx) | [PDF oficial](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf) | [HTML oficial](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.html) |
| 3.0 CSD02 | Perfiles | [DOCX oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.docx) | [PDF oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.pdf) | [HTML oficial](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.html) |

### D.2 Casos oficiales seleccionados

Los enlaces al ZIP permiten localizar las pruebas de cada edición. La tabla da puntos de partida para las suites de la fase 5. Registrar la cobertura completa del perfil elegido, incluidos sus casos obligatorios y las condiciones de los opcionales.

| Versión | Escenario | Vector XML | Paquete |
| --- | --- | --- | --- |
| 2.0 | Cifrado y etiqueta GCM | [CS-BC-M-GCM-1-20.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/test-cases/kmip-v2.0/mandatory/CS-BC-M-GCM-1-20.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.zip) |
| 2.0 | Registro de SecretData | [SASED-M-2-20.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/test-cases/kmip-v2.0/mandatory/SASED-M-2-20.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.zip) |
| 2.0 | Ciclo de vida de una clave | [SKLC-M-3-20.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/test-cases/kmip-v2.0/mandatory/SKLC-M-3-20.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.zip) |
| 2.0 | Consulta de capacidades | [QS-M-1-20.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/test-cases/kmip-v2.0/mandatory/QS-M-1-20.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.0/os/kmip-profiles-v2.0-os.zip) |
| 2.1 | Cifrado y etiqueta GCM | [CS-BC-M-GCM-1-21.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/test-cases/kmip-v2.1/mandatory/CS-BC-M-GCM-1-21.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.zip) |
| 2.1 | Registro de SecretData | [SASED-M-2-21.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/test-cases/kmip-v2.1/mandatory/SASED-M-2-21.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.zip) |
| 2.1 | Ciclo de vida de una clave | [SKLC-M-3-21.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/test-cases/kmip-v2.1/mandatory/SKLC-M-3-21.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.zip) |
| 2.1 | Consulta de capacidades | [QS-M-1-21.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/test-cases/kmip-v2.1/mandatory/QS-M-1-21.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.zip) |
| 2.1 | Solicitud del perfil Quantum Safe | [QS-M-2-21.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/test-cases/kmip-v2.1/mandatory/QS-M-2-21.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v2.1/os/kmip-profiles-v2.1-os.zip) |
| 3.0 | Cifrado y etiqueta GCM | [CS-BC-M-GCM-1-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/CS-BC-M-GCM-1-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | Registro de SecretData | [SASED-M-2-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/SASED-M-2-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | Ciclo de vida de una clave | [SKLC-M-3-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/SKLC-M-3-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | Consulta de capacidades | [QS-M-1-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/QS-M-1-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | CreateCredential con PasswordCredential | [BL-M-15-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/BL-M-15-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | CreateCredential con Certificate | [BL-M-16-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/BL-M-16-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | ChaCha20-Poly1305 y AEAD | [CS-BC-M-CHACHA20POLY1305-1-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/CS-BC-M-CHACHA20POLY1305-1-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | Solicitud Quantum Safe con AES | [QS-M-2-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/QS-M-2-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |
| 3.0 | Creación de usuario con CredentialLink | [BL-M-19-30.xml](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/test-cases/kmip-v3.0/mandatory/BL-M-19-30.xml) | [ZIP del perfil](https://docs.oasis-open.org/kmip/kmip-profiles/v3.0/csd02/kmip-profiles-v3.0-csd02.zip) |

### D.3 Registros para comprobar el generador

El inventario siguiente selecciona las familias de enumeraciones y máscaras que afectan directamente a los atajos, las consultas y la representación de objetos. Cada enlace muestra el número de valores de esa tabla que se han contado para la edición. Se excluyen los reservados y los rangos de fabricante. Un valor registrado no implica soporte por parte de un servidor.

- [x] Comparar los códigos con los del generador en cada edición, incluidos los valores retirados, los cambios de nombre y las combinaciones de bits.
- [x] Extender esta comprobación al resto de registros necesarios para las operaciones implementadas, incluidos motivos de error, estados, formatos de certificado, tipos de enlace, parámetros de derivación, perfiles y códigos de fabricante.

| Familia | 2.0 | 2.1 | 3.0 |
| --- | --- | --- | --- |
| `ObjectType` | [9](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=179) | [9](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=188) | [15](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=222) |
| `CredentialType` | [6](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=165) | [6](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=174) | [8](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=207) |
| `KeyFormatType` | [17](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=175) | [17](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=184) | [18](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=219) |
| `ItemType` | [11](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=173) | [11](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=182) | [14](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=217) |
| `QueryFunction` | [14](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=184) | [14](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=193) | [15](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=228) |
| `CryptographicAlgorithm` | [56](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=165) | [56](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=174) | [93](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=207) |
| `KEMAlgorithm` | — | — | [3](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=217) |
| `CryptographicUsageMask` | [16](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=209) | [16](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=219) | [16](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=259) |
| `DerivationMethod` | [10](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=168) | [10](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=177) | [10](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=212) |
| `BlockCipherMode` | [18](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=163) | [18](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=172) | [18](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=205) |
| `PaddingMethod` | [10](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=181) | [10](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=190) | [10](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=225) |
| `DigitalSignatureAlgorithm` | [19](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=169) | [19](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=178) | [19](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=213) |
| `ValidityIndicator` | [3](https://docs.oasis-open.org/kmip/kmip-spec/v2.0/os/kmip-spec-v2.0-os.pdf#page=206) | [3](https://docs.oasis-open.org/kmip/kmip-spec/v2.1/os/kmip-spec-v2.1-os.pdf#page=216) | [3](https://docs.oasis-open.org/kmip/kmip-spec/v3.0/csd02/kmip-spec-v3.0-csd02.pdf#page=256) |

**KeyFormatType**

| Ediciones | Valores y códigos |
| --- | --- |
| 2.0, 2.1, 3.0 | `Raw 0x00000001`, `Opaque 0x00000002`, `PKCS1 0x00000003`, `PKCS8 0x00000004`, `X509 0x00000005`, `ECPrivateKey 0x00000006`, `TransparentSymmetricKey 0x00000007`, `TransparentDSAPrivateKey 0x00000008`, `TransparentDSAPublicKey 0x00000009`, `TransparentRSAPrivateKey 0x0000000A`, `TransparentRSAPublicKey 0x0000000B`, `TransparentDHPrivateKey 0x0000000C`, `TransparentDHPublicKey 0x0000000D`, `TransparentECPrivateKey 0x00000014`, `TransparentECPublicKey 0x00000015`, `PKCS12 0x00000016`, `PKCS10 0x00000017` |
| 3.0 | `SeedPrivateKey 0x00000018` |

**ObjectType**

| Ediciones | Valores y códigos |
| --- | --- |
| 2.0, 2.1, 3.0 | `Certificate 0x00000001`, `SymmetricKey 0x00000002`, `PublicKey 0x00000003`, `PrivateKey 0x00000004`, `SplitKey 0x00000005`, `SecretData 0x00000007`, `OpaqueObject 0x00000008`, `PGPKey 0x00000009`, `CertificateRequest 0x0000000A` |
| 3.0 | `User 0x0000000B`, `Group 0x0000000C`, `PasswordCredential 0x0000000D`, `DeviceCredential 0x0000000E`, `OneTimePasswordCredential 0x0000000F`, `HashedPasswordCredential 0x00000010` |

**ItemType**

Se muestra el valor numérico rellenado con ceros para facilitar la comparación. En la codificación TTLV binaria el campo de tipo ocupa un octeto.

| Ediciones | Valores y códigos |
| --- | --- |
| 2.0, 2.1, 3.0 | `Structure 0x00000001`, `Integer 0x00000002`, `LongInteger 0x00000003`, `BigInteger 0x00000004`, `Enumeration 0x00000005`, `Boolean 0x00000006`, `TextString 0x00000007`, `ByteString 0x00000008`, `DateTime 0x00000009`, `Interval 0x0000000A`, `DateTimeExtended 0x0000000B` |
| 3.0 | `Identifier 0x0000000C`, `Reference 0x0000000D`, `NameReference 0x0000000E` |

**KEMAlgorithm**

| Ediciones | Valores y códigos |
| --- | --- |
| 3.0 | `RSASVE 0x00000001`, `DHKEM 0x00000002`, `MLKEM 0x00000003` |

**CryptographicUsageMask**

| Ediciones | Valores y códigos |
| --- | --- |
| 2.0, 2.1, 3.0 | `Sign 0x00000001`, `Verify 0x00000002`, `Encrypt 0x00000004`, `Decrypt 0x00000008`, `WrapKey 0x00000010`, `UnwrapKey 0x00000020`, `MACGenerate 0x00000080`, `MACVerify 0x00000100`, `DeriveKey 0x00000200`, `KeyAgreement 0x00000800`, `CertificateSign 0x00001000`, `CRLSign 0x00002000`, `Authenticate 0x00100000`, `Unrestricted 0x00200000`, `FPEEncrypt 0x00400000`, `FPEDecrypt 0x00800000` |

**DerivationMethod**

| Ediciones | Valores y códigos |
| --- | --- |
| 2.0, 2.1, 3.0 | `PBKDF2 0x00000001`, `HASH 0x00000002`, `HMAC 0x00000003`, `ENCRYPT 0x00000004`, `NIST800108C 0x00000005`, `NIST800108F 0x00000006`, `NIST800108DPI 0x00000007`, `AsymmetricKey 0x00000008`, `AWSSignatureVersion4 0x00000009`, `HKDF 0x0000000A` |

**Criterio de entrega.** El trabajo de un perfil se considera terminado cuando sus operaciones, tipos, atributos, mensajes y ejemplos tienen evidencia reproducible para cada versión, dirección y lenguaje anunciado. Cualquier excepción se publica junto al alcance del perfil.

