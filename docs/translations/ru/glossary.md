# Глоссарий русского перевода

Как называется каждое понятие в русской документации, чтобы одно и то же
английское слово на всех страницах было одним и тем же русским. Правила для
всех языков описаны в [Translating](../../translating.md). Если нужного слова
здесь нет, его добавляют в том же изменении, где оно понадобилось.

## Как писать

- Просто и коротко: одна мысль на предложение. Длинное английское предложение
  превращается в два русских.
- Сначала безличная форма или настоящее время («ключ создаётся на сервере»,
  «для подключения нужен сертификат»). К читателю обращаемся на «вы», со
  строчной буквы: «ваш сервер», «запустите».
- Шаги и советы пишутся в повелительном наклонении: «Выполните», «Проверьте».
- Заголовки по возможности начинаются с существительного: «Подключение», а не
  «Подключаться». Прописная буква только в первом слове, точки в конце нет.
- Кавычки «ёлочки», тире с пробелами. Буква «ё» пишется всегда: «учётные»,
  «обёрнутый», «её».
- Числа, версии и единицы остаются как в английском: 1.5.0, 200 ms, 5696,
  16 MiB. Десятичный разделитель — точка.
- `Код` не склоняется. Если нужен падеж, перед ним ставится слово: «настройка
  `crl_file`», «в методе `send()`».
- Имена операций и объектов KMIP тоже не склоняются: «запрос *Create*»,
  «операция *Locate* находит», «в состоянии *Active*».
- *may* — «может»; *must* — «должен», «обязательно», «нужно»; *should* —
  «следует». Одно другим не заменяется: в предупреждении эта разница защищает
  ключи.
- *does not have to*, *need not* — «не нужно», «не обязан», а не «не должен»: это
  не запрет. *Must not* — «нельзя», «не должен».

## Что легко перепутать

- *Batch* и *package* по-русски оба «пакет». Поэтому «пакет» — это только то,
  что публикуется в npm, Maven, NuGet или PyPI, а *batch* в KMIP — «батч».
- *Thread* и *stream* по-русски оба «поток». «Поток» — это *thread*; *stream* —
  «поток данных», всегда двумя словами.
- *Log* — «лог», *journal* — «журнал». «Журналом» называются журнал аудита,
  журнал переноса и журнал изменений.
- *Key* — только «ключ». Аргумент команды, который начинается с `--`, —
  «параметр», а не «ключ».
- *Decrypt* — «расшифровать», *decryption* — «расшифрование». «Дешифрование»
  означает взлом шифра и здесь не употребляется.
- *Open* для запечатанных данных — «открыть», а не «вскрыть»: вскрывают чужой
  шифр.
- *Destroy* (объект KMIP) — «уничтожить», *erase* (секрет в памяти) — «стереть»,
  *delete* (атрибут, файл) — «удалить». Это три разных действия.
- *Verify* для подписи и сертификата — «проверить»; *verification* сервера
  целиком, со всеми её проверками, — «верификация».
- *Refuse* — «отклонить» (запрос) или «отказать» (в действии), *fail* —
  «завершиться ошибкой».
- *Vendor* — «производитель», *provider* (Terraform, OpenSSL, CSI) —
  «провайдер».

## Что остаётся на английском

| Термин | Почему |
|---|---|
| Всё, что выделено курсивом и пишется с прописной буквы: *Create*, *Unique Identifier*, *Active* | Это имена из стандарта KMIP. Так они выглядят в спецификации, в трассировках и в ошибках. |
| Типы KMIP: Text String, Byte String, Date Time, Big Integer | Так же. |
| Всё, что оформлено как `код`, команды, имена настроек и файлов, тексты ошибок | Читатель ищет их в том виде, в каком их вывела программа. |
| KMS (мужской род: «KMS ответил»), HSM, TTLV, TLS, mTLS, PKCS#11, JWT, JWK Set, KEM, MAC, IV, nonce, C ABI, BYOK, CRL, PEM, DER | Так говорят и по-русски. |
| guard, feature (в Cargo), future, wheel, workflow, pull request, commit | Русские варианты длиннее или понятны хуже; guard ещё и имя класса во всех языках. Не склоняются. |
| Rust, Java, Spring Boot, Terraform и другие названия продуктов | Имена собственные. |

## Термины

| По-английски | По-русски |
|---|---|
| activate, active | активировать, активный |
| additional authenticated data | дополнительные аутентифицируемые данные |
| answer, response | ответ |
| answer (verb) | отвечать |
| application | приложение |
| argument | аргумент |
| asynchronous, blocking | асинхронный, блокирующий |
| attacker | злоумышленник |
| attempt | попытка |
| attribute | атрибут |
| audit, audit log | аудит, журнал аудита |
| authentication tag | тег аутентификации |
| authority (that signs certificates) | центр сертификации |
| backend | бэкенд |
| backup | резервная копия |
| balancer | балансировщик |
| batch, batch item | батч, элемент батча |
| battery (of a verification) | полный набор проверок |
| big integer | большое целое |
| binding | биндинг |
| blind index | слепой индекс |
| breaking change | несовместимое изменение |
| buffer | буфер |
| build (noun, verb) | сборка, собрать |
| cache | кеш |
| call | вызов |
| callback | колбэк |
| certificate, client certificate | сертификат, клиентский сертификат |
| changelog | журнал изменений |
| cipher suite | набор шифров |
| ciphertext, plaintext | шифртекст, открытый текст |
| claim (of a server) | то, что заявляет сервер; заявленное |
| client | клиент |
| clone (of the repository) | клон репозитория |
| column, row, field (of a database) | столбец, строка, поле |
| command line | командная строка |
| compromise, compromised | компрометация, скомпрометированный |
| connect, connection | подключиться, соединение |
| crate | крейт |
| credential | учётные данные |
| crypto-agility | криптогибкость |
| data key | ключ данных |
| decision record | запись о решении |
| default, by default | значение по умолчанию, по умолчанию |
| dependency | зависимость |
| deprecated | устаревший |
| derive a key | выработать производный ключ |
| destroy | уничтожить |
| directory, folder | каталог, папка |
| driver | драйвер |
| encoding (TTLV, JSON, XML) | кодировка |
| encrypt, encryption; decrypt, decryption | зашифровать, шифрование; расшифровать, расшифрование |
| envelope, envelope encryption | конверт, конвертное шифрование |
| enumeration | перечисление |
| environment variable | переменная окружения |
| error kind | вид ошибки |
| event, event loop | событие, цикл событий |
| evidence | подтверждение |
| exit code, exit status | код завершения |
| expire, end (a certificate) | истечь; срок действия заканчивается |
| export, import | экспорт, импорт |
| exporter | экспортёр |
| fake server | сервер-имитация |
| feature (of the library) | возможность |
| field | поле |
| file | файл |
| fingerprint (of a value) | отпечаток |
| flag | флаг |
| formerly: Eviden KMS (formerly Cosmian KMS) 5.30.0; Eviden KMS 5.30.0, formerly Cosmian KMS | ранее: Eviden KMS (ранее Cosmian KMS) 5.30.0; Eviden KMS 5.30.0, ранее Cosmian KMS |
| front end (of an HSM) | сервис перед HSM |
| gap, known gap | пробел, известный пробел |
| guide | руководство |
| handler | обработчик |
| handshake | рукопожатие TLS |
| hash | хеш, хешировать |
| header (of a message; of C) | заголовок; заголовочный файл |
| hint | подсказка |
| hook, request hook | хук, хук запросов |
| identifier | идентификатор |
| idle (a connection) | простаивающее |
| in flight | выполняющийся |
| in the clear, plain | в открытом виде |
| instant server | мгновенный сервер |
| inventory | инвентаризация |
| issue (a certificate) | выпустить |
| item (of a message; of a list) | элемент |
| journal | журнал |
| key block | блок ключа |
| key exchange group | группа обмена ключами |
| key management server, key manager | сервер управления ключами |
| key material | ключевой материал |
| key, key pair | ключ, пара ключей |
| lease | аренда |
| library, shared library, native library | библиотека, динамическая библиотека, нативная библиотека |
| life of a key | жизненный цикл ключа |
| link, linking (of a program) | линковать, линковка |
| listener | слушатель |
| lock | блокировка |
| log, logs | лог, логи |
| managed object | управляемый объект |
| mask, usage mask | маска, маска использования |
| memory, stack, heap | память, стек, куча |
| message | сообщение |
| metrics and traces | метрики и трассировки |
| mutual TLS | взаимный TLS |
| nesting | вложенность |
| object | объект |
| on, off | включено, выключено |
| operation | операция |
| option | параметр |
| overwrite (a secret) | затереть |
| padding | дополнение |
| passphrase, password | парольная фраза, пароль |
| payload | полезная нагрузка |
| placeholder (the *ID Placeholder*) | плейсхолдер |
| plugin | плагин |
| pod | под |
| policy | политика |
| pool | пул |
| post-quantum | постквантовый |
| preview (a request) | посмотреть до отправки |
| private key, public key | закрытый ключ, открытый ключ |
| probe | зонд |
| profile, server profile | профиль, профиль сервера |
| program | программа |
| protect | защищать |
| provider | провайдер |
| proxy | прокси |
| raw (message, tree) | необработанное |
| receipt | квитанция |
| recipe | рецепт |
| refinement (of a shortcut) | уточнение |
| refuse | отклонить, отказать |
| rehearsal | пробный прогон |
| release (noun, verb) | релиз, выпустить |
| renew, renewal (of a certificate) | продлить, продление |
| report | отчёт |
| request | запрос |
| request form (as opposed to a shortcut) | форма с запросом |
| retire (a key) | вывести из эксплуатации |
| retry | повтор, повторить |
| revocation list | список отозванных сертификатов |
| revoke | отозвать |
| rewrap | переобернуть, переобёртывание |
| rotate, rotation | ротировать, ротация |
| round trip | обмен с сервером |
| run (of the probe, a transfer, a verification) | прогон |
| sample (policy, code) | пример |
| script | скрипт |
| seal, open (an envelope) | запечатать, открыть |
| secret | секрет |
| server | сервер |
| server for tests; test server (`kmipkit-test-server`) | сервер для тестов; тестовый сервер |
| setting | настройка |
| shared secret | общий секрет |
| shortcut | краткий вызов |
| sign, signature, verify | подписать, подпись, проверить |
| signature algorithm | алгоритм подписи |
| source, target (of a transfer) | источник, приёмник |
| span | спан |
| specification, standard | спецификация, стандарт |
| spelling, form | написание, форма |
| split key, share | разделённый ключ, доля |
| state | состояние |
| store (of policies, of keys) | хранилище |
| stream | поток данных |
| strict, lenient | строгий, нестрогий |
| structure | структура |
| suite (of the envelope; of tests) | набор алгоритмов; набор тестов |
| supply chain | цепочка поставок |
| support | поддерживать |
| surrogate pair | суррогатная пара |
| tag (of KMIP; of Git; of GCM) | тег |
| tenant | тенант |
| test, test vector | тест, тестовый вектор |
| thread, thread-safe | поток, потокобезопасный |
| threat model | модель угроз |
| throwaway certificates | одноразовые сертификаты |
| ticket | тикет |
| timeout | тайм-аут |
| token | токен |
| trace | трассировка |
| transcript | запись обмена |
| transfer | перенос |
| transparent key | прозрачный ключ |
| transport | транспорт |
| trust | доверять |
| upgrade | обновиться, обновление |
| usage limits | лимиты использования |
| user name | имя пользователя |
| vendor, vendor extension | производитель, расширение производителя |
| verification (of a server) | верификация |
| wait | ожидание |
| warning (the block) | предупреждение |
| wrap, unwrap, wrapped key | обернуть, развернуть, обёрнутый ключ |
| wrapping, wrapping key | обёртывание, обёртывающий ключ |
| CI job | задание |
| critical (a *Message Extension*) | критичное |
| draft (KMIP 3.0) | черновик |
| identity (of a client) | кто такой клиент |
| off by default | по умолчанию выключено |
| OASIS test cases, case player | тесты OASIS, проигрыватель тестов |
| only reads (a request) | только читает |
| runtime, at run time | среда выполнения, во время выполнения |
| target (a file that is written) | файл назначения |
| to cost (a setting, in time or calls) | стоить |
| unread (an item, a payload) | без разбора |
| asset, principal, sink, surface (of the threat model) | ценность, субъект, приёмник, поверхность |
| at most | не больше |
| constraints, defaults (of a server) | ограничения, значения по умолчанию |
| look (at a KMS, of the operator) | обращение |
| namespace | пространство имён |
| TLS session, reusing a session | сессия TLS, повторное использование сессии |
| to let in, to get in (a listener) | впустить, войти |
| to migrate, migration (of a key) | выполнить миграцию, миграция |
| a program with more rights than who started it (setuid) | больше прав, чем у того, кто её запустил |
| seed | seed |

**Что чем защищено.** «Ключ, который защищает ключ KMS» читается в обе стороны: пишем «ключ, который защищён ключом KMS» (a key that a KMS key protects). Так же с *open*, *encrypt*, *sign*, *wrap* и *replace*, когда по-русски именительный и винительный падежи совпадают: не «то, что открывает только этот ключ», а «то, что можно открыть только этим ключом»; не «ключ, который заменяет новый», а «ключ, на смену которому приходит новый».
