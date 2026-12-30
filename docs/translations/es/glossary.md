# Glosario del español

Cómo se dice cada cosa en la documentación en español, para que la misma
palabra inglesa sea siempre la misma en todas las páginas. Las reglas para
todos los idiomas están en [Translating](../../translating.md). Quien
necesite una palabra que no está aquí la añade en el mismo cambio.

## La forma

- Español de España: *fichero*, *ordenador*, *cifrar* (nunca *encriptar*).
- Frases cortas, con el sujeto cerca del verbo. Si una frase inglesa sale
  larga, son dos.
- Primero la forma impersonal («se crea una clave», «para conectar hace
  falta»). Cuando hay que hablarle al lector, de tú («tu servidor»,
  «prueba»), nunca de usted.
- Los pasos de una lista van en imperativo de tú: «Ejecuta», «Abre».
- Los títulos, con mayúscula solo en la primera palabra y sin punto.
- Comillas «así». Los nombres de operación van con artículo masculino o sin
  él: «un *Create*», «*Locate* encuentra».
- Las cifras y las unidades se dejan como en inglés: 1.5.0, 200 ms, 5696.
- *may* es «puede»; *must*, «tiene que» o «debe»; *should*, «conviene» o
  «debería». No se cambia uno por otro: en un aviso, la diferencia protege
  claves.

Lo que hubo que corregir más veces al comparar con el inglés:

- «Esperar» o «esperar a que», nunca «esperar por».
- *a test holds it* es «lo garantiza» o «lo cubre una prueba», no «lo sujeta».
- *it asks first* es «el comando pide confirmación antes»: «pregunta antes»
  parece una orden al lector.
- El *Tag* de KMIP y el *target* de una línea de registro son «tag» y «target».
  «Etiqueta» es la de autenticación de GCM, y la de git.
- *source-generated* es «generado al compilar».

## Lo que se queda en inglés

| Término | Por qué |
|---|---|
| Lo que va en cursiva con mayúscula: *Create*, *Unique Identifier*, *Active* | Son nombres del estándar KMIP y así salen en la especificación, en las trazas y en los errores. |
| Todo lo que va como `código`, los comandos, los ajustes, los textos de error | Se escriben tal cual. |
| KMS, HSM, TTLV, TLS, mTLS, PKCS#11, JWT, JWK Set, KEM, IV, *nonce*, *hash* | Se dicen así en español. |
| binding, pool, hook, token, ticket, proxy, callback, crate, wheel, runtime, driver, pod, plugin, script, listener, changelog | Un desarrollador español las dice así. Son masculinas, menos la wheel. |
| Rust, Java, Spring Boot, Terraform... y los nombres de productos | Son nombres propios. |

## Los términos

| Inglés | Español |
|---|---|
| activate, active | activar, activa |
| answer (noun, verb) | respuesta, responder |
| application | aplicación |
| argument | argumento |
| attacker | atacante |
| attribute | atributo |
| audit | auditoría |
| authentication tag | etiqueta de autenticación |
| backup | copia de seguridad |
| C ABI | ABI de C |
| batch, batch item | lote, elemento del lote |
| blind index | índice ciego |
| blocking | bloqueante |
| breaking change | cambio incompatible |
| buffer | búfer |
| build | compilar, compilación |
| call | llamada |
| certificate, client certificate | certificado, certificado de cliente |
| cipher suite | conjunto de cifrado |
| ciphertext, plaintext | texto cifrado, texto en claro |
| claim (of a server) | lo que declara, declaración |
| client | cliente |
| command line | línea de comandos |
| connection | conexión |
| credential | credencial |
| crypto-agility | criptoagilidad |
| data key | clave de datos |
| database, row, column | base de datos, fila, columna |
| default, by default | valor por defecto, por defecto |
| dependency | dependencia |
| deprecated | obsoleto |
| destroy | destruir |
| directory, folder | directorio, carpeta |
| encoding | codificación |
| encrypt, decrypt | cifrar, descifrar |
| envelope, envelope encryption | sobre, cifrado de sobre |
| environment variable | variable de entorno |
| error kind | tipo de error |
| event | evento |
| evidence | prueba, nunca *evidencia* |
| exit status | código de salida |
| expire, expiry; end (a certificate, a lease) | caducar, caducidad; terminar |
| exporter | exportador |
| failure | fallo |
| fake server | servidor simulado |
| feature (of the library; of Cargo) | función; feature |
| field | campo |
| file | fichero |
| fingerprint (of a value) | huella |
| front end | servicio que hay delante |
| guard (of crypto-agility) | guarda, femenino: «una guarda» |
| guide | guía |
| handler | manejador |
| handshake | negociación TLS |
| header | cabecera |
| hint | pista |
| identifier | identificador |
| integer, enumeration, structure | entero, enumeración, estructura |
| inventory | inventario |
| item (of a message; of a list) | item, sin tilde; elemento |
| journal | diario |
| key block | bloque de clave |
| key exchange group | grupo de intercambio de claves |
| key manager | gestor de claves |
| key material | material de clave |
| key, key pair | clave, par de claves |
| known gap | carencia conocida |
| lease | concesión |
| library, shared library | biblioteca, biblioteca compartida |
| lifetime, life of a key | duración, vida de una clave |
| lock | bloqueo |
| log | registro; «los logs» de la biblioteca |
| managed object | objeto gestionado |
| mask, usage mask | máscara, máscara de uso |
| measured | medido |
| memory, stack, heap | memoria, pila, montón |
| message | mensaje |
| mutual TLS | TLS mutuo |
| nesting | anidamiento |
| object | objeto |
| on, off | activado, desactivado |
| operation | operación |
| option, setting | opción, ajuste |
| padding | relleno |
| passphrase, password | frase de paso, contraseña |
| payload (of a message; of a sealed envelope) | contenido; datos cifrados |
| plain, in the clear | en claro |
| policy | política |
| post-quantum | poscuántico |
| private key, public key | clave privada, clave pública |
| probe | sonda; «sondear» |
| program | programa |
| protect | proteger |
| receipt | recibo |
| recipe | receta |
| refuse | rechazar |
| release | versión publicada; «publicar» |
| renew | renovar |
| report | informe |
| request hook | hook de peticiones |
| request, response | petición, respuesta |
| retry | reintento, reintentar |
| revocation list | lista de revocación |
| revoke | revocar |
| rotate, rotation | rotar, rotación |
| round trip | viaje de ida y vuelta |
| sample | muestra |
| seal, open (an envelope) | sellar, abrir |
| secret | secreto |
| server | servidor |
| server profile | perfil de servidor |
| shared secret | secreto compartido |
| shortcut | atajo |
| sign, signature, verify | firmar, firma, verificar |
| signature algorithm | algoritmo de firma |
| source, target (of a transfer) | origen, destino |
| specification, standard (KMIP); standard (PCI DSS, ENS: rules to follow) | especificación, estándar; norma |
| spelling, form | escritura, forma |
| split key, share | clave dividida, parte |
| state | estado |
| store (of policies) | almacén |
| stream | flujo |
| suite (of the envelope; of a verification: `kmip`, `data`) | suite |
| battery (a verification program); the whole test suite | batería |
| supply chain | cadena de suministro |
| tag (of KMIP; of Git) | tag; etiqueta |
| tenant | inquilino |
| test | prueba |
| test vector | vector de prueba |
| thread, thread-safe | hilo, seguro entre hilos |
| threat model | modelo de amenazas |
| timeout | tiempo límite |
| to be issued again | emitirse otra vez |
| to keep (a record; a key) | guardar, conservar |
| trace | traza |
| trust | confiar |
| upgrade | actualizar |
| usage limits | límites de uso |
| vendor, vendor extension | fabricante, extensión de fabricante |
| verification | verificación |
| warning (the block) | aviso |
| workflow | workflow |
| wrap, unwrap, wrapped key | envolver, desenvolver, clave envuelta |
| wrapping key | clave de envoltura |
| request form (as opposed to a shortcut) | la forma con petición |
| refinements (of a shortcut) | variantes |
| to preview (a request); a preview | verla antes de enviarla; vista previa |
| harmless | inofensivo |
| compromise (the reason of a *Revoke*) | compromiso |
| in flight | en curso |
| idle (a connection) | sin uso |
| to drop (a value, in Rust) | soltar: «al soltarlo» |
| arm (of a `match`) | rama |
| raw tree, raw message; raw send | sin tratar; envío sin leer |
| sign-off (of a commit) | la firma *Signed-off-by* |
| to come (a command that is not there yet) | más adelante |
| dry run | ensayo; `--dry-run`, cuando es la opción |
| standard input, output, error | la entrada, la salida, la salida de error estándar |
| placeholder (the *ID Placeholder*) | *placeholder*, en cursiva |
| to take a key out of use | sacarla de uso |
| tape, cartridge, tape drive, barcode | cinta, cartucho, unidad de cinta, código de barras |
| namespace (of XML, of a language; of Kubernetes) | espacio de nombres; namespace |
| release (on GitHub) | versión publicada |
| to accept (a listener) | aceptar conexiones |
| ledger (of the probe) | registro de lo creado |
| run (of the probe; of a transfer) | ejecución; proceso |
| rehearsal | ensayo |
| to rewrap | volver a envolver |
| to overwrite, to erase (a secret) | sobrescribir, borrar |
| flag (that a program sets) | marca |
| throwaway certificates | certificados de usar y tirar |
| in force, to put in force (a policy) | en vigor, poner en vigor |
| floor (a policy no other can lower) | política mínima |
| finding (of a guard) | hallazgo |
| mark (of the policies, on a key) | marca |
| warn mode | modo de aviso; Warn y Enforce, cuando es el nombre del modo |
| to enforce | imponer |
| to report (what a rule found) | informar de |
| serial (of a policy) | número de serie |
| it is due (to rotate) | le toca |
| to re-encrypt | volver a cifrar |
| replaced key | clave sustituida |
| "unknown" (the answer of a check) | «no se sabe» |
| status (of an error, in C and in the agility packages) | estado |
| to push (a new version) | enviar |
| to deprecate (a policy) | dejar obsoleta |
| guard rail | quitamiedos |
| cryptoperiod | criptoperiodo |
| pack (of policies, for a standard) | paquete |
| archive (of a release; PKCS#12) | archivo comprimido; archivo. Es el único *archivo*: un *file* es un fichero |
| to panic, a panic | entrar en pánico, un pánico |
| keyword argument | argumento con nombre |
| unset (a setting) | sin poner |
| from source (built) | desde las fuentes (compilado) |
| to come before, to win over (a setting) | tener prioridad sobre, ganar a |
| garbage collector; to be collected | recolector de basura; se lo lleva el recolector |
| record, setter, getter, bean, classpath, module path, traceback, future, addon | igual, en masculino |
| start (of a shortcut) | comienzo |
| frozen dataclass; context manager (Python) | dataclass inmutable; gestor de contexto |
| handle (of the C ABI) | handle, igual |
| completion function | función de finalización |
| lent (memory; a client of a pool) | prestado |
| to take (an item, that is freed by who takes it) | quedarse con |
| leak | fuga de memoria |
| build tag (Go) | tag de compilación |
| cross-compiling; static linking; race detector | compilación cruzada; enlazado estático; detector de carreras |
| to rename in place, changed in place | sin moverlo de sitio; se cambia sin sustituir |
| resource, data source (Terraform); write-only | recurso, fuente de datos; de solo escritura |
| constraints (of a server) | restricciones |
| digest (the value) | hash |
| claims (of a token) | claims, igual, en masculino |
| to retire (a key: revoke and destroy it) | retirar |
| threshold (of a split key) | umbral |
| seed (of a secret; of a generator) | semilla |
| attestation | atestación |
| vault; keystore | almacén de secretos; almacén de claves |
| more rights than who started it (setuid) | más permisos que quien lo arrancó |
| to bind (a key to its column) | atar |
| whole handshake (of TLS) | negociación entera |
| serials of a policy, the highest | números de serie, el más alto |
| wrong usage | uso incorrecto |
| a request at a time (a task) | petición a petición |
| to let in (a client, a certificate) | dejar entrar |
| to end (an opening) | terminar |
| formerly (the old name of a product) | antes: «Eviden KMS (antes Cosmian KMS)» |
| a server for tests (keytend-kmip-server); the test server (of the repository) | un servidor para pruebas; el servidor de pruebas |
| release candidate | versión candidata |
| to set (a setting, a profile) | fijar: «un perfil que no fija nada» |

Los del Reglamento (UE) 2024/2847, como los dice su texto oficial en español:

| Inglés | Español |
|---|---|
| Cyber Resilience Act | Reglamento de Ciberresiliencia |
| manufacturer | fabricante |
| open-source software steward | administrador de comunidad de programas informáticos de código abierto; después, administrador de comunidad |
| free and open-source software | programas informáticos libres y de código abierto. Fuera de ese apartado, «software libre» |
| product with digital elements | producto con elementos digitales |
| (actively) exploited vulnerability | vulnerabilidad aprovechada (activamente) |
| severe incident | incidente grave |
| to make available on the market | comercializar |
| support period | período de soporte |
| essential cybersecurity requirements | requisitos esenciales de ciberseguridad |
| due diligence | diligencia debida |
| declaration of conformity; CE marking | declaración de conformidad; marcado CE |
