# Glossaire du français

Comment chaque chose se dit dans la documentation en français, pour qu'un même
mot anglais soit toujours le même dans toutes les pages. Les règles communes à
toutes les langues sont dans [Translating](../../translating.md). S'il manque un
mot, il s'ajoute ici dans le même changement.

## La forme

- Français de France : *chiffrer* et *déchiffrer*, jamais *crypter* ; *clé*,
  jamais *clef* ; *bibliothèque*, jamais *librairie*.
- Des phrases courtes, le sujet près du verbe. Une phrase anglaise trop longue
  en donne deux.
- Au lecteur, *vous* (« votre serveur », « lancez »), jamais *tu*. Là où
  l'anglais ne lui parle pas, la forme impersonnelle suffit.
- Dans un tableau « Pour… », dans un titre et dans une liste de choses à faire,
  l'infinitif : « Se connecter », « Créer une clé ».
- Les titres n'ont de majuscule qu'au premier mot, et pas de point. Les
  majuscules gardent leurs accents : « À », « État ».
- Les guillemets sont « ainsi ». L'apostrophe se tape droite (`'`) : le site
  l'affiche courbe.
- Une espace insécable (U+00A0) avant `:`, `;`, `?`, `!` et `»`, après `«`, et
  entre un nombre et son unité. Jamais dans du code.
- Les noms d'opération sont masculins : « un *Create* », « le *Get* ».
- *From 1.5.0 on* se dit « À partir de la 1.5.0 ».
- Un programme se lance ou se teste « avec » un serveur (*against a server*), pas
  « contre » lui.
- *may have done it*, d'un serveur qui n'a pas répondu, est « l'a peut-être
  exécuté » : « a pu le faire » se lirait « a réussi à le faire ».
- *may* est « peut » ; *must*, « doit » ou « il faut » ; *should*, « devrait ».
  L'un ne remplace jamais l'autre : dans un avertissement, la différence protège
  des clés.
- *only* est « seulement », « uniquement » ou « ne… que ». Il ne se perd jamais.

## Ce qui reste en anglais

| Terme | Pourquoi |
|---|---|
| Ce qui est en italique avec une majuscule : *Create*, *Unique Identifier*, *Active* | Ce sont les noms du standard KMIP, tels qu'ils sont dans la spécification, les traces et les erreurs. |
| Les types de KMIP : Text String, Byte String, Big Integer, Date Time… | De même. Ils sont masculins : « un Byte String ». |
| Tout ce qui est en `code`, les commandes, les noms de paramètres, les textes d'erreur | Ils se cherchent tels quels. |
| Les titres des changelogs et des décisions d'architecture, dans le menu | Ces pages n'existent qu'en anglais. |
| KMS, HSM, TTLV, TLS, PKCS#11, JWT, JWK Set, KEM, MAC, IV, nonce, hash | C'est ainsi qu'on les dit en français. |
| binding, pool, thread, thread-safe, hook, handler, listener, callback, proxy, padding, span, tag, log, item, token (PKCS#11), provider, plugin, driver, wheel, crate, feature (de Cargo), workflow, pull request, changelog, big-endian | C'est ce que dit un développeur français. Tous sont masculins, sauf la crate, la feature, la wheel et la pull request. |
| Les unités : KiB, MiB, GiB, MB/s, ms | Les chiffres et leurs unités restent tels quels, dans les tableaux comme dans le texte. Seul le séparateur des milliers change, hors du code : « 262 144 », avec une espace insécable, parce que `262,144` se lirait comme un nombre décimal. |
| Rust, Java, Spring Boot, Terraform… et les noms de produits | Ce sont des noms propres. |

Trois de ces mots restent en anglais parce que le mot français dit déjà autre
chose dans ces pages :

- *log* est « log », parce que le « journal » est celui d'un transfert de clés ;
- *handler* est « handler », parce que le « gestionnaire » est celui des clés ;
- *provider* (d'OpenSSL, de Terraform, CSI) est « provider », parce que le
  « fournisseur » est celui d'un KMS (*vendor*).

## Les termes

| Anglais | Français |
|---|---|
| activate, active | activer, active |
| answer (noun, verb) | réponse, répondre |
| application | application |
| argument | argument |
| attempt | tentative |
| attribute | attribut |
| audit | audit |
| authentication tag | tag d'authentification |
| authority (of certificates) | autorité, autorité de certification |
| backup | sauvegarde |
| balancer | répartiteur de charge |
| batch, batch item | lot, élément du lot |
| battery (of a verification) | batterie de tests |
| blind index | index aveugle |
| blocking | bloquant |
| breaking change | changement incompatible |
| buffer | tampon |
| build (a program; a value) | compiler, compilation ; construire |
| byte | octet |
| C ABI | ABI C, féminin |
| call | appel |
| certificate, client certificate | certificat, certificat client |
| cipher suite | suite de chiffrement |
| ciphertext, plaintext | texte chiffré, texte en clair |
| claim (of a server) | ce qu'il déclare, déclaration |
| client | client |
| command line | ligne de commande |
| commitment (of a key, in the envelope) | engagement de clé |
| compromise (the reason of a *Revoke*) | compromission |
| connection | connexion |
| credential | informations d'identification |
| crypto-agility | crypto-agilité |
| data key | clé de données |
| database, row, column | base de données, ligne, colonne |
| default, by default | valeur par défaut, par défaut |
| dependency | dépendance |
| deprecated | obsolète |
| destroy | détruire |
| directory, folder | répertoire, dossier |
| draft (of a standard) | projet |
| encapsulate, decapsulate (a KEM) | encapsuler, décapsuler |
| encoding | encodage |
| encrypt, decrypt, encryption | chiffrer, déchiffrer, chiffrement |
| end (of a connection) | extrémité |
| envelope, envelope encryption | enveloppe, chiffrement d'enveloppe |
| environment variable | variable d'environnement |
| erase, overwrite | effacer, écraser |
| error kind | type d'erreur |
| event | événement |
| evidence | preuve |
| exit code, exit status | code de sortie |
| expire, end (a certificate) | expirer |
| exporter | exportateur |
| external key store (of AWS KMS) | magasin de clés externe |
| failure, to fail | échec, échouer |
| fake server | serveur factice |
| feature (of the library) | fonctionnalité |
| field | champ |
| findings (of crypto-agility) | constats |
| file | fichier |
| fingerprint (of a value) | empreinte |
| formerly (« Eviden KMS (formerly Cosmian KMS) ») | anciennement : « Eviden KMS (anciennement Cosmian KMS) » à la première mention d'une page, « Eviden KMS » ensuite. `Cosmian KMS` reste là où un programme l'écrit |
| garbage collector | ramasse-miettes |
| guard (of crypto-agility) | garde-fou |
| guide | guide |
| handshake | négociation TLS |
| hash (operation; value) | hachage, hacher ; hash |
| header | en-tête, masculin |
| health check | contrôle de santé |
| hint | indication |
| identifier | identifiant |
| in the clear, plain | en clair |
| integer, enumeration, structure | entier, énumération, structure |
| inventory | inventaire |
| issue (a certificate) | émettre |
| item (of a message; of a list) | item ; élément |
| journal | journal |
| key block | bloc de clé |
| key exchange group | groupe d'échange de clés |
| key manager | gestionnaire de clés |
| key material | matériel de clé |
| key, key pair | clé, paire de clés |
| label (of a key in PKCS#11) | étiquette |
| known gap | lacune connue |
| lease | bail, baux |
| library, shared library | bibliothèque, bibliothèque partagée |
| link (a program), static linking | lier, édition de liens statique |
| lock | verrou |
| log | log ; « les logs » de la bibliothèque |
| maker (of a KMS) | éditeur |
| managed object | objet géré |
| mask, usage mask | masque, masque d'utilisation |
| memory, stack, heap | mémoire, pile, tas |
| message | message |
| metric | métrique |
| mutual TLS | TLS mutuel |
| nesting | imbrication |
| object | objet |
| on, off | activé, désactivé |
| operation | opération |
| option, setting | option, paramètre |
| output (of an operation, kept on the server) | résultat |
| package | paquet |
| passphrase, password | phrase secrète, mot de passe |
| payload | charge utile |
| policy | politique |
| post-quantum | post-quantique |
| preview (of a request) | aperçu |
| private key, public key | clé privée, clé publique |
| probe | sonde ; « sonder » |
| program | programme |
| receipt | reçu |
| refinements (of a shortcut) | précisions |
| refuse | refuser |
| rehearsal | répétition à blanc |
| release | version publiée ; « publier » |
| renew, renewal | renouveler, renouvellement |
| report | rapport |
| request hook | hook de requêtes |
| request, response | requête, réponse |
| request form (as opposed to a shortcut) | la forme avec requête |
| retire (an object) | mettre hors service |
| retry (noun, verb) | nouvelle tentative, réessayer |
| revocation list | liste de révocation |
| revoke | révoquer |
| rewrap | réenvelopper |
| rotate, rotation | faire la rotation, rotation ; jamais « renouveler », qui est *renew* |
| round trip | aller-retour |
| row (of a table of a page) | ligne |
| run (of the probe; of a transfer) | exécution |
| run time (at) | à l'exécution |
| salt | sel |
| sample | exemple |
| seal, open (an envelope) | sceller, ouvrir |
| secret | secret |
| server | serveur |
| server profile | profil de serveur |
| shared secret | secret partagé |
| shortcut | raccourci |
| sign, signature, verify | signer, signature, vérifier |
| signature algorithm | algorithme de signature |
| source, target (of a transfer) | source, cible |
| specification, standard (KMIP); standard (PCI DSS, ENS: rules to follow) | spécification, standard ; norme |
| spelling, form | écriture, forme |
| split key, share | clé fractionnée, part |
| start (of a shortcut) | début d'appel |
| state | état |
| store (of policies) | magasin |
| stream | flux |
| suite (of the envelope; of tests) | suite |
| supply chain | chaîne d'approvisionnement |
| tenant | locataire |
| tape, tape drive | bande, lecteur |
| test | test |
| test vector | vecteur de test |
| threat model | modèle de menaces |
| throwaway certificates | certificats jetables |
| timeout | délai d'attente |
| token (JWT) | jeton |
| trace | trace |
| transcript (of the probe) | transcription |
| trust | faire confiance, de confiance |
| upgrade; update | mettre à niveau ; mettre à jour |
| usage limits | limites d'utilisation |
| user name | nom d'utilisateur |
| vendor, vendor extension | fournisseur, extension de fournisseur |
| verification | vérification |
| warning (the block) | avertissement |
| wrap, unwrap, wrapped key | envelopper, désenvelopper, clé enveloppée ; jamais « encapsuler », qui est celui d'un KEM |
| wrapping key | clé d'enveloppement |

## Les termes du règlement (UE) 2024/2847

Dans ce qui parle du Cyber Resilience Act, les mots sont ceux du texte officiel
en français.

| Anglais | Français |
|---|---|
| actively exploited vulnerability | vulnérabilité activement exploitée |
| due diligence | diligence raisonnable ; « faire preuve de » |
| free and open-source software | logiciel libre et ouvert |
| made available on the market | mis à disposition sur le marché |
| manufacturer | fabricant |
| open-source software steward | intendant de logiciels ouverts |
| product with digital elements | produit comportant des éléments numériques |
| severe incident | incident grave |
| support period | période d'assistance |
