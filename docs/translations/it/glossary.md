# Glossario dell'italiano

Come si dice ogni cosa nella documentazione in italiano, perché la stessa
parola inglese sia sempre la stessa in tutte le pagine. Le regole per tutte
le lingue sono in [Translating](../../translating.md). Chi ha bisogno di una
parola che qui manca la aggiunge nella stessa modifica.

## La forma

- L'italiano di chi sviluppa: le parole inglesi che si usano davvero restano
  in inglese, le altre no. Niente verbi inglesi con la desinenza italiana
  (*wrappare*, *settare*, *droppare*, *committare*).
- Frasi brevi, con il soggetto vicino al verbo. Se una frase inglese viene
  lunga, diventa due frasi.
- Prima la forma impersonale («si crea una chiave», «per connettersi serve»).
  Quando ci si rivolge a chi legge, si dà del tu («il tuo server»), mai del
  lei né del voi.
- I passi di un elenco sono all'imperativo, seconda persona: «Esegui», «Apri».
- I titoli hanno la maiuscola solo alla prima parola, e nessun punto finale.
  «What it does» è «Cosa fa»; un titolo con un verbo in *-ing* è un nome o un
  infinito («Installazione», «Aprire una connessione»).
- Virgolette "così" quando l'inglese le ha; negli esempi di questa pagina,
  «così».
- Le parole inglesi non prendono la *s* del plurale: i file, i thread, i token.
- *È* con l'accento, mai *E'*; *perché*, *poiché*, *né*, *sé*.
- La *d* eufonica solo davanti alla stessa vocale: «ed è», «ad avere», ma «e
  apre», «a ogni».
- I nomi delle operazioni sono maschili, o senza articolo: «un *Create*»,
  «*Locate* trova».
- Le cifre e le unità restano come in inglese: 1.5.0, 200 ms, 5696.
- *may* è «può»; *must*, «deve»; *should*, «dovrebbe» o «conviene». Non si
  scambiano: in un avviso, la differenza protegge delle chiavi.
- *Does not have to* non è «non deve», che è un divieto: è «non serve» o «non ha
  bisogno di».
- *From 1.5.0 on* è «Dalla 1.5.0».

## Ciò che resta in inglese

| Termine | Perché |
|---|---|
| Ciò che è in corsivo con la maiuscola: *Create*, *Unique Identifier*, *Active* | Sono nomi dello standard KMIP, e così appaiono nella specifica, nelle tracce e negli errori. |
| Tutto ciò che è `codice`, i comandi, le impostazioni, i testi degli errori | Si scrivono così come sono. |
| I tipi di KMIP: Text String, Byte String, Long Integer, Date Time | Sono nomi dello standard. |
| KMS, HSM, TTLV, TLS, mTLS, PKCS#11, JWT, JWK Set, KEM, IV, *nonce*, *hash* | In italiano si dicono così. |
| file, server, client, thread, pool, token, ticket, proxy, plugin, script, hook, binding, driver, runtime, pod, crate, buffer, log, tag, timeout, handshake, handler, listener, payload, header, padding, batch, stack, heap, stream, backup, audit, test, container, workflow, changelog, journal, span, exporter, flag, envelope, wrapping, lease, item | Chi sviluppa in Italia le dice così. Sono maschili. |
| password, passphrase, cache, directory, callback, policy, release, build, wheel, suite, supply chain, pull request | Come sopra, ma femminili. |
| post-quantum, thread-safe | Come aggettivi, invariabili: «chiavi post-quantum». |
| blind index | Il nome italiano non è in uso, e la classe si chiama `BlindIndex`. |
| Rust, Java, Spring Boot, Terraform... e i nomi dei prodotti | Sono nomi propri. |

## I termini

| Inglese | Italiano |
|---|---|
| activate, active | attivare, attiva |
| agree on (a version, a group) | negoziare |
| answer (noun, verb) | risposta, rispondere |
| application | applicazione |
| archive (of a release; PKCS#12) | archivio |
| argument | argomento |
| arm (of a `match`) | ramo |
| attacker | attaccante |
| attribute | attributo |
| authentication tag | tag di autenticazione |
| authority (of certificates) | autorità |
| balancer | bilanciatore |
| batch, batch item | batch, elemento del batch |
| battery (a verification program) | batteria di verifica; *suite* è ognuna delle sue parti (`kmip`, `data`) |
| blocking | bloccante |
| breaking change | modifica incompatibile |
| build (to), building | compilare, compilazione |
| built-in (a profile) | integrato |
| C ABI | ABI C: «l'ABI C» |
| call | chiamata |
| catch, throw (an exception) | intercettare, lanciare |
| certificate, client certificate, server's certificate | certificato, certificato client, certificato del server |
| cipher suite | suite di cifratura |
| ciphertext, plaintext | testo cifrato, testo in chiaro |
| claim (of a server) | ciò che dichiara, dichiarazione |
| clean up (the probe) | fare pulizia |
| command line | riga di comando |
| completion function | funzione di completamento |
| compromise (the reason of a *Revoke*) | compromissione |
| connect, connection | connettersi, connessione |
| constraints (of a server) | vincoli |
| credential | credenziale |
| crypto-agility | agilità crittografica |
| cryptography | crittografia |
| cryptoperiod | crittoperiodo |
| data key | chiave dati, plurale «chiavi dati» |
| data source, resource (Terraform); write-only | data source, risorsa; di sola scrittura |
| database, row, column | database, riga, colonna |
| default (noun), by default | valore predefinito, di default |
| delete, remove | eliminare, rimuovere |
| dependency | dipendenza |
| deprecate (a policy) | deprecare |
| deprecated | deprecato |
| derive | derivare |
| destroy | distruggere |
| directory, folder | directory, cartella |
| dry run | prova a vuoto |
| due (to rotate) | è ora di ruotarla |
| encoding | codifica |
| encrypt, decrypt, encryption | cifrare, decifrare, cifratura; mai *criptare* |
| enforce | far rispettare; *Enforce* e *Warn* se sono i nomi delle modalità |
| envelope encryption | cifratura envelope |
| environment variable | variabile d'ambiente |
| erase (a secret) | cancellare |
| error kind | tipo di errore |
| evidence | prova |
| exit code, exit status | codice di uscita |
| expire, end (a certificate) | scadere, scadenza |
| failure | errore; «non è un errore». Con il verbo: «non riesce» |
| fake server | server simulato |
| feature (of the library; of Cargo) | funzionalità; feature |
| field | campo |
| fill (a field) | riempire; mai *compilare*, che è *build* |
| finding (of a guard) | rilievo |
| fingerprint (of a value) | impronta |
| floor (a policy no other can lower) | policy minima |
| formerly (the old name of a product) | in precedenza: «Eviden KMS (in precedenza Cosmian KMS)» la prima volta in una pagina, poi «Eviden KMS» |
| free (memory) | liberare |
| from source | dai sorgenti |
| garbage collector | garbage collector |
| guard (of crypto-agility) | guardia |
| guide | guida |
| handle (of the C ABI) | handle, maschile |
| harmless | innocuo |
| hint | suggerimento |
| identifier | identificatore |
| idle (a connection) | inattiva |
| in flight | in corso |
| in force, put in force (a policy) | in vigore, mettere in vigore |
| in place (to change, to rename) | sul posto |
| in the clear, plain | in chiaro |
| install | installare, installazione |
| integer, enumeration, structure (not as a name of KMIP) | intero, enumerazione, struttura |
| inventory | inventario |
| issue (a certificate) | emettere |
| item (of a message; of a list) | item; elemento |
| keep (a record; a key) | conservare |
| key block | blocco della chiave |
| key exchange group | gruppo di scambio delle chiavi |
| key manager | gestore di chiavi |
| key material | materiale della chiave |
| key, key pair | chiave, coppia di chiavi |
| keyword argument | argomento con nome |
| known gap | lacuna nota |
| leak | leak di memoria |
| ledger (of the probe) | registro degli oggetti creati |
| lenient | tollerante |
| lent (memory, a client of a pool) | prestato |
| library, shared library | libreria, libreria condivisa |
| life of a key | ciclo di vita di una chiave |
| link (a library), static linking | collegare, collegamento statico |
| lock | lock |
| managed object | oggetto gestito |
| mark (of the policies, on a key) | contrassegno |
| mask, usage mask | maschera, maschera d'uso |
| measure | misurare |
| memory | memoria |
| message | messaggio |
| move (keys to a server) | trasferire |
| mutual TLS | TLS reciproco (mTLS) |
| nesting | annidamento |
| object | oggetto |
| off, on | disattivato, attivato |
| operation | operazione |
| option, setting | opzione, impostazione |
| pack (of policies, for a standard) | pacchetto di policy |
| panic | panic, maschile; «va in panic» |
| peer | l'altra estremità |
| perform (a request) | eseguire |
| placeholder | segnaposto |
| play back (a transcript), transcript | riprodurre, trascrizione |
| preview (a request) | vedere in anteprima, anteprima |
| private key, public key | chiave privata, chiave pubblica |
| probe | sonda; «sondare» |
| program | programma |
| push (a new version, an object) | inviare |
| re-encrypt | cifrare di nuovo |
| receipt | ricevuta |
| recipe | ricetta |
| refinements, to refine (a shortcut) | precisazioni, precisare |
| refuse | rifiutare |
| rehearsal | simulazione |
| release (noun, verb) | release, pubblicare |
| renew, renewal | rinnovare, rinnovo |
| replaced key | chiave sostituita |
| report | rapporto; una segnalazione, se è di un problema |
| request hook | hook delle richieste |
| request, response | richiesta, risposta |
| retire (an object) | ritirare |
| retry | nuovo tentativo, ritentare |
| revocation list | lista di revoca |
| revoke | revocare |
| rewrap | rifare il wrapping |
| rotate, rotation | ruotare, rotazione |
| round trip | round trip |
| run (of the probe, of a transfer) | esecuzione |
| run time, at run time | runtime, a runtime |
| sample | esempio |
| seal, open (an envelope) | sigillare, aprire |
| secret | segreto |
| seed | seme |
| serial (of a policy) | numero di serie |
| server for tests (a product) | server per i test; *server di test* è `kmipkit-test-server` |
| server profile | profilo del server; «il profilo di un server», «i profili dei server» |
| shared secret | segreto condiviso |
| shortcut | scorciatoia |
| sign, signature, verify | firmare, firma, verificare |
| signature algorithm | algoritmo di firma |
| source, target (of a transfer) | origine, destinazione |
| specification, standard | specifica, standard |
| split key, share | chiave divisa, parte |
| standard input, output, error | standard input, standard output, standard error |
| state | stato |
| store (of policies, of keys) | archivio |
| store (to) | salvare |
| straight over TLS | direttamente su TLS |
| support (to) | supportare |
| tag (of KMIP; of Git) | tag |
| take a key out of use | ritirarla dall'uso |
| tape, tape library, drive | nastro, libreria di nastri, unità |
| test vector | vettore di test |
| threat model | modello delle minacce |
| TLS session | sessione TLS |
| throwaway certificates | certificati usa e getta |
| trace | traccia |
| transport | trasporto |
| trusted (a certificate, an authority) | attendibile |
| unset (a setting) | non impostata |
| upgrade | aggiornare, aggiornamento |
| usage limits | limiti d'uso |
| vendor, vendor extension | produttore, estensione del produttore |
| verification | verifica |
| warning (the block) | avviso |
| whole handshake | handshake intero |
| win over, come before (a setting) | prevalere su |
| wrap, unwrap | fare il wrapping, annullare il wrapping |
| wrapped key | chiave con wrapping |
| wrapping key | chiave di wrapping |

## I termini del Cyber Resilience Act

Sono quelli del testo ufficiale in italiano del Regolamento (UE) 2024/2847, e si
usano solo quando si parla di esso.

| Inglese | Italiano |
|---|---|
| actively exploited vulnerability | vulnerabilità attivamente sfruttata |
| CE marking | marcatura CE |
| due diligence | dovuta diligenza |
| essential cybersecurity requirements | requisiti essenziali di cibersicurezza |
| free and open-source software | software libero e open source |
| make available on the market | mettere a disposizione sul mercato |
| manufacturer | fabbricante; *produttore* è il *vendor* di un'estensione |
| open-source software steward | gestore di software open source |
| product with digital elements | prodotto con elementi digitali |
| severe incident | incidente grave |
| support period | periodo di assistenza |
