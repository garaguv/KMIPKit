# Glossário do português do Brasil

Como se diz cada coisa na documentação em português do Brasil, para que a
mesma palavra inglesa seja sempre a mesma em todas as páginas. As regras para
todos os idiomas estão em [Translating](../../translating.md). Quem precisar
de uma palavra que não está aqui a acrescenta na mesma mudança.

## A forma

- Português do Brasil, na ortografia em vigor: *arquivo*, *conexão*, *registro*,
  *contêiner*. Sem formas de Portugal (*ficheiro*, *ligação*, *utilizador*,
  “está a fazer”).
- Frases curtas, com o sujeito perto do verbo. Se uma frase inglesa fica
  longa, vira duas.
- Primeiro a forma impessoal ou a voz ativa com sujeito (“cria-se uma chave”,
  “o servidor cria a chave”). Quando é preciso falar com o leitor, *você*, sem
  repetir o pronome onde o verbo basta: “seu servidor”, “se você tem um HSM”.
  Nunca *tu* nem *o senhor*.
- Os passos de uma lista vão no imperativo: “Execute”, “Abra”, “Guarde”.
- Os títulos, com maiúscula só na primeira palavra e sem ponto. Um título
  inglês em *-ing* é um infinitivo ou um substantivo (“Conectar”,
  “Instalação”), nunca um gerúndio.
- Aspas curvas “assim”. Nomes de produto e de operação não levam aspas.
- O KMIPKit, o KMIP, o KMS e as operações são masculinos: “um *Create*”, “o
  *Get*”; no começo da frase podem ir sem artigo: “*Locate* encontra”.
- *This library* é “esta biblioteca”.
- Os números e as unidades ficam como no inglês: 1.5.0, 200 ms, 5696.
- *may* é “pode”; *must*, “tem que” ou “deve”; *should*, “convém” ou
  “deveria”. Não se troca um pelo outro: em um aviso, a diferença protege
  chaves.
- *only* fica junto do que limita: “só o servidor”, “revogada só se estiver
  *Active*”.

## O que fica em inglês

| Termo | Por quê |
|---|---|
| O que vai em itálico com maiúscula: *Create*, *Unique Identifier*, *Active* | São nomes do padrão KMIP e assim aparecem na especificação, nos traces e nos erros. |
| Tudo o que vai como `código`, os comandos, as configurações, os textos de erro | Escrevem-se tal e qual. |
| KMS, HSM, TTLV, TLS, mTLS, PKCS#11, JWT, JWK Set, KEM, IV, *nonce*, *hash* | Dizem-se assim em português. |
| binding, pool, hook, token, ticket, proxy, callback, crate, wheel, runtime, driver, pod, plugin, script, listener, handler, buffer, timeout, handshake, padding, lock, log, trace, span, backup, changelog, tenant, workflow, event loop | Um desenvolvedor brasileiro as diz assim. São masculinas. |
| thread, string, tag, flag, release, feature (do Cargo) | Também, e são femininas: “uma thread”, “a tag”. |
| Rust, Java, Spring Boot, Terraform... e os nomes de produtos | São nomes próprios. |

## Os termos que mais se confundem

- **Padrão.** *The standard* (o KMIP) é “o padrão KMIP”, sempre com o nome,
  porque *default* também é “padrão”: “valor padrão”, “por padrão”. Um
  conjunto de regras a cumprir (PCI DSS, ENS) é “norma”.
- **Empacotar e encapsular.** *Wrap* (cifrar uma chave com outra chave) é
  “empacotar”: “chave empacotada”, “chave de empacotamento”. “Encapsular” é só
  a operação de um KEM (ML-KEM, *Encapsulate*). As duas coisas estão nas mesmas
  páginas, e trocar uma pela outra diz algo falso.
- **Funcionalidade e recurso.** *Feature* é “funcionalidade”; “recurso” é só o
  *resource* do Terraform ou do Kubernetes.
- **Criptografar.** *Encrypt* e *decrypt* são “criptografar” e
  “descriptografar”, nunca *encriptar* nem *decriptar*. *Ciphertext* é “texto
  cifrado” e *cipher*, “cifra”.
- **Requisição e solicitação.** *Request* é sempre “requisição”.
- **Falha e erro.** *Failure* é “falha”; *error*, o que o programa recebe, é
  “erro”.
- **Verificar.** *Verify* e *check* são “verificar”; *Signature Verify* e os
  outros nomes não se traduzem.
- **Os termos do Regulamento (UE) 2024/2847** (Cyber Resilience Act) são os do
  texto oficial em português, mesmo quando no Brasil se diria de outra forma:
  “fabricante”, “produto com elementos digitais”, “administrador de software de
  código-fonte aberto” (*open-source software steward*, sempre inteiro, para não
  se confundir com o administrador de um sistema), “software livre e de
  código-fonte aberto”, “vulnerabilidade ativamente explorada”, “incidente
  grave”, “período de apoio”, “requisitos essenciais”, “diligência devida”,
  “declaração de conformidade”, “marcação CE”; *report* é “notificar”. Só *legal
  person* muda: “pessoa jurídica”, porque “pessoa coletiva” não se usa no Brasil.
  Fora do regulamento, *open source* é “código aberto”.

## Os termos

| Inglês | Português do Brasil |
|---|---|
| activate, active | ativar, ativa |
| adapter | adaptador |
| answer (noun, verb) | resposta, responder |
| application | aplicação |
| approved cryptography | criptografia aprovada |
| archive (PKCS#12; of a release) | arquivo PKCS#12; pacote compactado |
| argument | argumento |
| attacker | atacante |
| attribute | atributo |
| audit | auditoria |
| authentication tag | tag de autenticação |
| authority (that signs certificates) | autoridade certificadora |
| batch, batch item | lote, item do lote |
| battery (of a verification) | bateria |
| blind index | índice cego |
| blocking | bloqueante |
| breaking change | mudança incompatível |
| build | compilar, compilação |
| C ABI | ABI de C |
| call | chamada |
| certificate, client certificate | certificado, certificado de cliente |
| cipher suite | conjunto de cifras |
| ciphertext, plaintext | texto cifrado, texto em claro |
| claim (of a server) | o que ele declara, declaração |
| client | cliente |
| command line | linha de comando |
| compromise (the reason of a *Revoke*) | comprometimento |
| connection | conexão |
| credential | credencial |
| crypto-agility | agilidade criptográfica |
| data key | chave de dados |
| database, row, column | banco de dados, linha, coluna |
| decision record | registro de decisão |
| default, by default | valor padrão, por padrão |
| dependency | dependência |
| deprecated | obsoleto |
| destroy | destruir |
| directory, folder | diretório, pasta |
| encoding | codificação |
| encrypt, decrypt, encryption | criptografar, descriptografar, criptografia |
| end (of a connection) | ponta, lado |
| envelope, envelope encryption | envelope, criptografia de envelope |
| environment variable | variável de ambiente |
| error kind | tipo de erro |
| event | evento |
| evidence | evidência |
| exception, to throw | exceção, lançar |
| exit status | código de saída |
| expire, expiry; end (a certificate, a lease) | expirar, vencimento; terminar |
| external key store (of AWS KMS) | armazenamento de chaves externo |
| fake server | servidor simulado |
| feature (of the library; of Cargo) | funcionalidade; feature |
| field | campo |
| file | arquivo |
| fingerprint (of a value) | impressão digital |
| flag (that a program sets) | flag |
| free (memory) | liberar |
| front end | serviço que fica na frente |
| guard (of crypto-agility) | guarda, feminino: “uma guarda” |
| guide | guia, masculino |
| harmless | inofensivo |
| header (of a message, of HTTP; of C) | cabeçalho; header |
| hint | dica |
| host name | nome do host |
| identifier | identificador |
| idle (a connection) | ociosa |
| in flight | em andamento |
| integer, enumeration, structure | inteiro, enumeração, estrutura |
| inventory | inventário |
| issue, to be issued again | emitir, emitir de novo |
| item (of a message; of a list) | item |
| journal | diário |
| key block | bloco de chave |
| key exchange group | grupo de troca de chaves |
| key manager | gerenciador de chaves |
| key material | material de chave |
| key, key pair | chave, par de chaves |
| known gap | lacuna conhecida |
| lease | concessão |
| ledger (of the probe) | registro do que foi criado |
| library, shared library | biblioteca, biblioteca compartilhada |
| lifetime, life of a key | duração, ciclo de vida de uma chave |
| link (a library) | linkar |
| listen, accept (a listener) | escutar, aceitar conexões |
| managed object | objeto gerenciado |
| mask, usage mask | máscara, máscara de uso |
| measured | medido |
| memory, stack, heap | memória, pilha, heap |
| message | mensagem |
| mutual TLS | TLS mútuo |
| nesting | aninhamento |
| OASIS case player | executor de casos da OASIS |
| on, off | ativado, desativado |
| on the wire | na rede |
| operation | operação |
| option, setting | opção, configuração |
| overwrite, erase (a secret) | sobrescrever, apagar |
| passphrase, password | frase secreta, senha |
| payload (of a message; of a sealed envelope) | conteúdo; dados criptografados |
| peer | interlocutor |
| performance | desempenho |
| plain, in the clear | em claro |
| policy | política |
| post-quantum | pós-quântico |
| preview (a request) | ver antes de enviar |
| private key, public key | chave privada, chave pública |
| probe | sonda; “sondar” |
| program | programa |
| protect | proteger |
| random bytes | bytes aleatórios |
| raw tree, raw message; raw send | árvore bruta, mensagem bruta; envio sem interpretar |
| receipt (of a batch) | recibo |
| recipe | receita |
| refinements (of a shortcut) | variações |
| refuse | recusar |
| rehearsal | ensaio |
| release (the files and notes of a version); to release | release; publicar |
| renew | renovar |
| report | relatório |
| request form (as opposed to a shortcut) | a forma com requisição |
| request hook | hook de requisições |
| request, response | requisição, resposta |
| resource (of Terraform, of Kubernetes) | recurso |
| retire (a key) | aposentar; onde o inglês diz que é destruída, também se diz |
| retry | nova tentativa, tentar de novo |
| revocation list | lista de revogação |
| revoke | revogar |
| rewrap | empacotar de novo |
| rotate, rotation | rotacionar, rotação |
| round trip | ida e volta |
| run (of the probe; of a transfer) | execução |
| sample | exemplo |
| seal, open (an envelope) | selar, abrir |
| secret | segredo |
| server | servidor |
| server profile | perfil de servidor |
| share (of a split key) | parte |
| shared secret | segredo compartilhado |
| shortcut | atalho |
| sign, signature, verify | assinar, assinatura, verificar |
| signature algorithm | algoritmo de assinatura |
| source, target (of a transfer) | origem, destino |
| specification, standard (KMIP); standard (PCI DSS, ENS) | especificação, padrão KMIP; norma |
| spelling, form | grafia, forma |
| split key | chave dividida |
| state | estado |
| store (of policies, of keys) | armazenamento |
| stream | fluxo |
| suite (of the envelope; of tests) | suíte |
| supply chain | cadeia de suprimentos |
| support (a server; a client) | oferecer; aceitar. Nunca *suportar* |
| test | teste |
| test vector | vetor de teste |
| thread-safe | seguro entre threads |
| threat model | modelo de ameaças |
| throwaway certificates | certificados descartáveis |
| to drop (a value, in Rust) | descartar: “ao ser descartado” |
| to keep (a record; a key; a connection) | guardar; manter |
| trust | confiar |
| upgrade | atualizar |
| troubleshooting | solução de problemas |
| usage limits | limites de uso |
| vendor, vendor extension | fabricante, extensão de fabricante |
| verification | verificação |
| warning (the block) | aviso |
| wrap, unwrap, wrapped key | empacotar, desempacotar, chave empacotada |
| wrapping key | chave de empacotamento |
| magic (of a format) | número mágico |
| key commitment | compromisso da chave |
| bound part (of an envelope) | parte vinculada |
| rename, renamed over it | renomear, renomeado sobre ele |
| snippet (of an editor) | trecho |
| drift (of a Secret) | desvio |
| kept in step | sincronizado |
| to stop (a run, a comparison) | interromper; “parar” só onde não se confunde com a preposição “para” |
| due to rotate | que já deveria ter sido rotacionada; “já é hora de rotacioná-la” |
| tape, drive, cartridge | fita, unidade, cartucho |
| convenience (over the standard) | conveniência |
| archive (of a server, for objects) | arquivo morto |
| "a key (that) a KMS key protects" | “uma chave protegida por uma chave do KMS”, ou o sujeito antes do verbo; nunca “que protege uma chave do KMS” |
| formerly Cosmian KMS | “Eviden KMS (antigo Cosmian KMS)” na primeira menção de uma página, “Eviden KMS” depois. Fica “Cosmian KMS” onde fica no inglês: em `código`, no nome que o servidor diz |
| server for tests | servidor de testes |
| release candidate | versão candidata |
