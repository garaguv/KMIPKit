# Glossar für das Deutsche

Wie jeder Begriff in der deutschen Dokumentation heißt, damit dasselbe
englische Wort auf allen Seiten dasselbe deutsche ist. Die Regeln für alle
Sprachen stehen in [Translating](../../translating.md). Wer ein Wort braucht,
das hier fehlt, ergänzt es in derselben Änderung.

## Die Form

- Kurze Sätze, das Verb nicht erst am Ende einer langen Klammer. Wird ein
  englischer Satz lang, werden daraus zwei.
- Zuerst die unpersönliche Form („Der Server erzeugt den Schlüssel“, „Zum
  Verbinden wird ein Zertifikat benötigt“). Wo die Leserin oder der Leser
  angesprochen werden muss, mit „Sie“, nie mit „du“.
- Schritte stehen im Imperativ mit „Sie“: „Führen Sie … aus“, „Öffnen Sie …“.
  In Tabellen, die eine Aufgabe nennen („To … Read …“), steht der Infinitiv:
  „Einen Schlüssel erzeugen“.
- Überschriften sind Nominalgruppen oder Infinitive, ohne Punkt: „Fehler“,
  „Objekte finden“, „Verbindung herstellen“. Nur Substantive und das erste Wort
  werden großgeschrieben.
- Anführungszeichen „so“. Wo der englische Text Code zeigt, bleibt er Code.
- Auslassungspunkte mit Leerzeichen davor: „*Create*, *Get* …“. In Code und in
  zitierten Fehlertexten bleiben sie `...`.
- Zusammensetzungen mit einer Abkürzung oder einem englischen Wort bekommen
  einen Bindestrich: KMIP-Server, TLS-Handshake, AES-Schlüssel, `Client`-Objekt.
- Operationen sind Neutrum oder stehen ohne Artikel: „ein *Create*“, „*Locate*
  findet …“. Kursives wird nicht gebeugt und nicht zusammengesetzt.
- Versionen, Größen, Zeiten und Ports bleiben wie im Englischen: 1.5.0, 200 ms,
  16 MiB, 5696. *From 1.3.0 on* ist „Ab 1.3.0“.
  Nur die Tausender trennt ein geschütztes Leerzeichen statt des Kommas: 262 144,
  denn „262,144“ liest sich im Deutschen als Dezimalzahl.
- Personen neutral, wo es ohne Umweg geht („wer den Port erreicht“). *user*,
  *attacker* und *client* sind Fachwörter: Benutzer, Angreifer, Client.

*may*, *must* und *should* werden nie vertauscht. In einer Warnung schützt der
Unterschied Schlüssel:

| Englisch | Deutsch |
|---|---|
| may (es ist möglich) | kann |
| may (es ist erlaubt) | darf |
| must | muss |
| must not, may not | darf nicht (nie „muss nicht“) |
| need not | muss nicht, braucht nicht |
| should | sollte |
| cannot | kann nicht |

Leicht zu verwechseln:

- „Standard“ ist immer der KMIP-Standard oder eine andere Norm. Ein *default* ist
  der „Standardwert“ oder, wo es kein Wert ist, die „Voreinstellung“; *by default*
  ist „standardmäßig“.
- *probe* ist „die Sonde“. Die deutsche Probe ist eine Stichprobe (*sample*).
- *eventually* ist „schließlich“, nicht „eventuell“.
- *to destroy* ist „vernichten“ und endgültig. *to delete*, *to erase* und *to
  remove* sind „löschen“ oder „entfernen“.
- *shortcut* ist im Client die „Kurzform“ eines Aufrufs, nicht die Tastenkombination.
- *verify* ist bei Signaturen, MACs und ganzen Servern „verifizieren“. Ein
  Zertifikat, eine Einstellung und alles, was im Englischen *check* heißt, wird
  „geprüft“.
- *answer* und *response* sind beide „Antwort“.

## Was englisch bleibt

| Begriff | Warum |
|---|---|
| Kursives mit großem Anfangsbuchstaben: *Create*, *Unique Identifier*, *Active* | Namen des KMIP-Standards. So stehen sie in der Spezifikation, in den Traces und in den Fehlern. |
| Alles, was als `Code` steht, Befehle, Einstellungen, Fehlertexte | Wird geschrieben, wie es ist. |
| KMS, HSM, TTLV, TLS, mTLS, PKCS#11, JWT, JWK Set, KEM, IV, Nonce, Hash, MAC, SBOM, CBOM | Heißen im Deutschen so. |
| der Batch, der Pool, der Client, der Server, der Thread, der Hook, der Handler, der Listener, der Callback, der Puffer (eingedeutscht), der Exporter, der Trace, der Span, der Handshake, der Timeout, der Exit-Code, der Container, der Proxy, der Pod, der Guard | Deutschsprachige Entwickler sagen sie so. Das Geschlecht steht fest. |
| das Binding, das Token, das Item, das Tag (von KMIP und von Git), das Log, das Release, das Changelog, das Wheel, das Plugin, das Crate, das Skript, das Backend, das Audit, das Repository | Ebenso. |
| die Cipher-Suite, die Suite, die Exception, die ABI, die API, die Lease, die Runtime, die Shared Library | Ebenso. |
| der Envelope, die Envelope-Verschlüsselung | So heißen sie bei den Cloud-Anbietern auf Deutsch, und so heißt die Klasse. |
| der Blind Index | Es gibt kein eingeführtes deutsches Wort. |
| Rust, Java, Spring Boot, Terraform … und Produktnamen | Eigennamen. |

## Die Begriffe

| Englisch | Deutsch |
|---|---|
| accept (a connection, a server) | annehmen; akzeptieren |
| activate, active | aktivieren, aktiv |
| alias | Alias |
| answer (noun, verb) | Antwort, antworten |
| application | Anwendung |
| approval | Freigabe |
| argument | Argument |
| associated data, additional authenticated data | zusätzliche authentifizierte Daten |
| asynchronous | asynchron |
| attacker | Angreifer |
| attempt | Versuch |
| attribute | Attribut |
| audit | Audit |
| authentication tag | Authentifizierungs-Tag |
| authority (that signs certificates) | Zertifizierungsstelle |
| backup | Backup |
| balancer | Load-Balancer |
| batch, batch item | Batch, Batch-Element |
| binding | Binding |
| blind index | Blind Index |
| blocking | blockierend |
| breaking change | inkompatible Änderung |
| build | bauen, Build |
| C ABI | C-ABI |
| cache, cached | zwischenspeichern, zwischengespeichert |
| call | Aufruf |
| carry (a message) | übertragen |
| certificate, client certificate | Zertifikat, Client-Zertifikat |
| chain (of certificates) | Zertifikatskette |
| ciphertext, plaintext | Chiffrat, Klartext |
| claim (of a server) | Angabe; „gibt an“ |
| clean up | aufräumen |
| client | Client |
| command, command line | Befehl, Kommandozeile |
| compile, compiler | kompilieren, Compiler |
| compliance, to comply | Konformität, erfüllen |
| compromise | Kompromittierung |
| configuration | Konfiguration |
| connect, connection | verbinden, Verbindung |
| constant | Konstante |
| context (of an envelope) | Kontext |
| credential | Zugangsdaten (Plural) |
| crypto-agility | Kryptoagilität |
| data key | Datenschlüssel |
| database, row, column | Datenbank, Zeile, Spalte |
| default, by default | Standardwert oder Voreinstellung, standardmäßig |
| dependency | Abhängigkeit |
| deprecated | veraltet |
| destroy | vernichten |
| directory, folder | Verzeichnis, Ordner |
| disk | Datenträger |
| draft | Entwurf |
| encoding | Kodierung |
| encrypt, decrypt | verschlüsseln, entschlüsseln |
| enumeration | Enumeration |
| envelope, envelope encryption | Envelope, Envelope-Verschlüsselung |
| environment variable | Umgebungsvariable |
| escape (control characters) | maskieren |
| ephemeral | flüchtig |
| erase (a secret in memory) | löschen; mit Nullen überschreiben |
| error, error kind | Fehler, Fehlerart |
| event | Ereignis |
| evidence | Nachweis, Beleg |
| exception | Exception |
| expire, end (a certificate) | ablaufen |
| extension | Erweiterung |
| fail, failure | fehlschlagen, Fehler |
| fake server | simulierter Server |
| feature (of the library; of Cargo) | Funktion; Feature |
| field | Feld |
| file | Datei |
| fingerprint | Fingerabdruck |
| flag | Flag |
| formerly (the old name of a product) | ehemals: „Eviden KMS (ehemals Cosmian KMS)“ bei der ersten Nennung einer Seite, danach „Eviden KMS“; in Code bleibt `Cosmian KMS` |
| free (memory) | freigeben |
| guard (of crypto-agility) | Guard |
| guide | Anleitung |
| handshake | Handshake |
| header | Header |
| hint | Hinweis |
| host name | Hostname |
| identifier | Kennung |
| instant server (of the measurements) | Sofortserver |
| inventory | Inventar |
| item (of a message; of a list) | Item; Element, Eintrag |
| journal (of a transfer) | Journal |
| keep, kept | behalten; aufbewahren |
| key block | Schlüsselblock |
| key exchange group | Schlüsselaustauschgruppe |
| key manager | Schlüsselverwaltungssystem |
| key material | Schlüsselmaterial |
| key of the KMS, KMS key | Schlüssel des KMS, KMS-Schlüssel |
| key store | Schlüsselspeicher |
| key, key pair | Schlüssel, Schlüsselpaar |
| known gap | bekannte Lücke |
| language (of programming) | Sprache |
| lease | Lease |
| ledger (of the probe) | Objektprotokoll; nie „Journal“ (das der Übertragung), nie „Protokoll“ allein (das Netzprotokoll) |
| library, shared library | Bibliothek, Shared Library |
| life of a key | Lebenszyklus eines Schlüssels |
| let in, get in (to a listener, a server) | einlassen; „wird nicht eingelassen“ |
| lifetime | Lebensdauer |
| limit | Grenze, Limit |
| link (a program) | linken |
| log, the library's logs | Log, die Logs der Bibliothek |
| maintenance | Pflege |
| managed object | verwaltetes Objekt |
| mask, usage mask | Maske, Verwendungsmaske |
| measured | gemessen |
| memory, stack, heap | Speicher, Stack, Heap |
| message | Nachricht; bei einem Fehler: Meldung |
| metrics and traces | Metriken und Traces |
| mutual TLS | gegenseitiges TLS (mTLS) |
| name (attribute, of a key) | Name |
| nesting, level | Verschachtelung, Ebene |
| none (as a default value) | keiner; „none: required“ ist „keiner: erforderlich“ |
| notice (*Notify*) | Mitteilung |
| object | Objekt |
| on the wire | auf der Leitung |
| on, off | eingeschaltet, ausgeschaltet |
| opaque object | opakes Objekt; *Opaque Object* als KMIP-Name |
| operation | Operation |
| option, setting | Option, Einstellung |
| outcome | Ergebnis |
| padding | Padding |
| passphrase, password | Passphrase, Passwort |
| payload | Payload, Neutrum: das *Request Payload* |
| peer | Gegenstelle |
| perform (an operation) | ausführen |
| placeholder | Platzhalter |
| plain, in the clear | im Klartext |
| policy | Richtlinie |
| post-quantum key | Post-Quanten-Schlüssel |
| preview (a request) | Vorschau; vorab ansehen |
| private key, public key | privater Schlüssel, öffentlicher Schlüssel |
| probe | Sonde |
| product | Produkt |
| program | Programm |
| protect | schützen |
| raw | roh; „Rohnachricht“ |
| recipe | Rezept |
| reconnect | die Verbindung wieder aufbauen |
| record (in a server) | Eintrag |
| refinement (of a shortcut) | Ergänzung |
| refuse, refusal | ablehnen, Ablehnung |
| rehearsal, to rehearse | Probelauf, proben |
| release | Release, veröffentlichen |
| release candidate | Release Candidate |
| renew, renewal | erneuern, Erneuerung |
| report | Bericht |
| request form (as opposed to a shortcut) | Form mit Anfrage |
| request hook | Anfrage-Hook |
| request, response | Anfrage, Antwort |
| required, optional | erforderlich, optional |
| retire (a key) | außer Betrieb nehmen |
| retry | Wiederholung, wiederholen |
| revocation list | Sperrliste (CRL) |
| revoke | widerrufen |
| rewrap | neu verpacken |
| rotate, rotation | rotieren, Rotation |
| round trip | Roundtrip |
| run (of the probe, of a transfer) | Lauf |
| run time | Laufzeit |
| safe | sicher |
| salt | Salt |
| sample | Beispiel; Stichprobe |
| seal, open (an envelope); sealed data | versiegeln, öffnen; versiegelte Daten |
| secret | Geheimnis |
| segment | Segment |
| serial (of a policy) | Seriennummer |
| server for tests (keytend-kmip-server) | Server für Tests; nie „Testserver“, das ist `kmipkit-test-server` |
| server profile, profile | Serverprofil, Profil |
| shared secret | gemeinsames Geheimnis |
| shortcut | Kurzform |
| sign, signature | signieren, Signatur |
| signature algorithm | Signaturalgorithmus |
| source, target (of a transfer) | Quelle, Ziel |
| specification, standard | Spezifikation, Standard |
| spelling, form (of a name) | Schreibweise, Form |
| split key, share | geteilter Schlüssel, Teil |
| state | Zustand |
| state, status (of the project) | Stand |
| stop (a run, a listener) | beenden; ein Batch: anhalten |
| store (of policies) | Speicher |
| stream | Stream |
| strict | strikt: „Server, die nicht strikt sind“ |
| structure | Struktur |
| supply chain | Lieferkette |
| support (a feature) | unterstützen |
| tenant | Mandant |
| test, test vector | Test, Testvektor |
| the other end | die Gegenseite |
| tape, cartridge, tape drive | Band, Kassette, Bandlaufwerk |
| thread-safe | threadsicher |
| threat model | Bedrohungsmodell |
| throwaway certificates | Wegwerfzertifikate |
| transcript | Mitschnitt |
| transfer, moving keys | Übertragung, Schlüssel übertragen |
| transport | Transport |
| troubleshooting | Fehlerbehebung |
| trust | vertrauen |
| upgrade | Aktualisierung, aktualisieren |
| TLS session | TLS-Session, feminin; sie wird „wiederverwendet“ |
| usage limits | Verwendungslimits |
| value | Wert |
| vendor, vendor extension | Hersteller, Herstellererweiterung |
| verdict | Urteil |
| verification (of a server), battery | Verifikation |
| verify | verifizieren; ein Zertifikat: prüfen |
| wait | warten, Wartezeit |
| warning (the block) | Warnung |
| wrap, unwrap, wrapped key | verpacken, auspacken, verpackter Schlüssel |
| wrapping key | Wrapping-Schlüssel |
| zero (as a value) | 0, nie „Null“: das liest sich wie `null` |

## Relativsätze

Wo Nominativ und Akkusativ gleich aussehen („Daten, die das Programm
verschlüsselt“), steht das Passiv: „Daten, die vom Programm verschlüsselt
werden“. Wer was tut, muss sich eindeutig lesen lassen.

## Die Verordnung (EU) 2024/2847 (Cyber Resilience Act)

| Englisch | Deutsch |
|---|---|
| manufacturer | Hersteller |
| open-source software steward | Verwalter quelloffener Software |
| free and open-source software | freie und quelloffene Software |
| product with digital elements | Produkt mit digitalen Elementen |
| (actively) exploited vulnerability | (aktiv) ausgenutzte Schwachstelle |
| severe incident | schwerwiegender Sicherheitsvorfall |
| support period | Unterstützungszeitraum |
| essential cybersecurity requirements | grundlegende Cybersicherheitsanforderungen |
| due diligence | die gebotene Sorgfalt |
| declaration of conformity, CE marking | Konformitätserklärung, CE-Kennzeichnung |
