<div class="kmip-hero">
  <div class="kmip-hero-bg" aria-hidden="true"></div>
  <div class="kmip-hero-inner">
    <div class="kmip-badge">
      <span class="kmip-badge-dot"></span>
      v1.6.0 &middot; KMIP 2.0 &middot; 2.1 &middot; 3.0
    </div>
    <h1 class="kmip-hero-title">One KMIP client.<br><span class="kmip-gradient-text">Eight languages.</span></h1>
    <p class="kmip-hero-subtitle">
      A modern, standard-first client library for talking to Key Management Systems and HSMs &mdash; built once in Rust and shipped natively for Rust, Python, Go, Java, C#, Node.js, C++, and C with zero runtime binding dependencies.
    </p>
    <div class="kmip-hero-actions">
      <a class="kmip-btn kmip-btn-primary" href="../guide/getting-started/what-is-kmip.html">Get Started &rarr;</a>
      <a class="kmip-btn kmip-btn-secondary" href="../guide/rust/quickstart.html">Quickstart Guides</a>
      <a class="kmip-btn kmip-btn-ghost" href="https://github.com/garaguv/KMIPKit">GitHub</a>
    </div>
  </div>
</div>

<div class="kmip-quickbox" data-quickbox>
  <div class="kmip-quickbox-head">
    <div class="kmip-quickbox-tabs" role="tablist" aria-label="Choose a language">
      <button type="button" class="kmip-qtab active" data-lang="rust" role="tab" aria-selected="true">Rust</button>
      <button type="button" class="kmip-qtab" data-lang="python" role="tab" aria-selected="false">Python</button>
      <button type="button" class="kmip-qtab" data-lang="go" role="tab" aria-selected="false">Go</button>
      <button type="button" class="kmip-qtab" data-lang="java" role="tab" aria-selected="false">Java</button>
      <button type="button" class="kmip-qtab" data-lang="csharp" role="tab" aria-selected="false">C#</button>
      <button type="button" class="kmip-qtab" data-lang="node" role="tab" aria-selected="false">Node.js</button>
      <button type="button" class="kmip-qtab" data-lang="cpp" role="tab" aria-selected="false">C++</button>
      <button type="button" class="kmip-qtab" data-lang="c" role="tab" aria-selected="false">C</button>
    </div>
    <a class="kmip-quickbox-guide-link" data-qlink href="../guide/rust/quickstart.html">Open Rust Quickstart &rarr;</a>
  </div>
  <div class="kmip-quickbox-install">
    <code class="kmip-install-cmd" data-qcmd>cargo add kmipkit</code>
    <button type="button" class="kmip-copy-pill" data-qcopy aria-label="Copy install command">Copy</button>
  </div>
  <div class="kmip-quickbox-panels">
    <div class="kmip-qpanel active" data-lang="rust" data-cmd="cargo add kmipkit" data-href="../guide/rust/quickstart.html" data-label="Open Rust Quickstart">
      <pre><code class="language-rust">let mut client = Client::builder("kms.example.com").tls(tls).connect()?;
let key = client
    .create_aes_key(256)
    .name("payments")
    .usage(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT)
    .send()?
    .unique_identifier;
client.activate(&amp;key).send()?;
let enc = client.encrypt(&amp;key, b"sensitive payload").parameters(gcm).send()?;</code></pre>
    </div>
    <div class="kmip-qpanel" data-lang="python" data-cmd="pip install kmipkit" data-href="../guide/python/quickstart.html" data-label="Open Python Quickstart">
      <pre><code class="language-python">with Client(Options(host="kms.example.com", ca_file="ca.pem",
                    certificate_file="client.pem", key_file="client.key")) as client:
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = client.create_aes_key(256, name="payments", usage=usage).unique_identifier
    client.activate(key)
    enc = client.encrypt(key, b"sensitive payload", cryptographic_parameters=gcm)</code></pre>
    </div>
    <div class="kmip-qpanel" data-lang="go" data-cmd="go get github.com/garaguv/KMIPKit/bindings/go@v1.6.0" data-href="../guide/go/quickstart.html" data-label="Open Go Quickstart">
      <pre><code class="language-go">client, err := kmipkit.Connect(options)
defer client.Close()
created, err := client.CreateAESKey(ctx, 256, kmipkit.WithName("payments"),
    kmipkit.WithUsage(kmipkit.CryptographicUsageMaskEncrypt|kmipkit.CryptographicUsageMaskDecrypt))
_, err = client.Activate(ctx, kmipkit.NewActivateRequest(created.UniqueIdentifier))
enc, err := client.Encrypt(ctx, kmipkit.NewEncryptRequest(created.UniqueIdentifier, data, kmipkit.WithParameters(gcm)))</code></pre>
    </div>
    <div class="kmip-qpanel" data-lang="java" data-cmd="io.github.kmipkit:kmipkit:1.6.0 (Maven Central)" data-href="../guide/java/quickstart.html" data-label="Open Java Quickstart">
      <pre><code class="language-java">try (Client client = Client.connect(options)) {
    Id key = client.createAesKey(256)
        .name("payments")
        .usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
        .send().uniqueIdentifier();
    client.activate(key).send();
    EncryptResponse enc = client.encrypt(key, data).parameters(gcm).send();
}</code></pre>
    </div>
    <div class="kmip-qpanel" data-lang="csharp" data-cmd="dotnet add package KmipKit" data-href="../guide/csharp/quickstart.html" data-label="Open C# Quickstart">
      <pre><code class="language-csharp">using var client = Client.Connect(options);
Id key = client.CreateAesKey(256)
    .WithName("payments")
    .WithUsage(CryptographicUsageMask.Encrypt | CryptographicUsageMask.Decrypt)
    .Send().UniqueIdentifier!;
client.Activate(key).Send();
EncryptResponse enc = client.Encrypt(key, data).WithParameters(gcm).Send();</code></pre>
    </div>
    <div class="kmip-qpanel" data-lang="node" data-cmd="npm install kmipkit" data-href="../guide/node/quickstart.html" data-label="Open Node.js Quickstart">
      <pre><code class="language-ts">const client = await Client.connect({ host: 'kms.example.com', caFile: 'ca.pem',
  certificateFile: 'client.pem', keyFile: 'client.key' });
try {
  const { uniqueIdentifier: key } = await client.createAesKey(256, {
    name: 'payments', usage: CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
  });
  await client.activate(key);
  const enc = await client.encrypt(key, Buffer.from('sensitive payload'), { cryptographicParameters: gcm });
} finally { await client.close(); }</code></pre>
    </div>
    <div class="kmip-qpanel" data-lang="cpp" data-cmd="cmake -DKMIPKIT_CPP_FETCH_C=ON (v1.6.0 release archive)" data-href="../guide/cpp/quickstart.html" data-label="Open C++ Quickstart">
      <pre><code class="language-cpp">auto client = kmipkit::Client::connect(options);
auto key = client.create_aes_key(256)
    .name("payments")
    .usage(spec::CryptographicUsageMask::Encrypt | spec::CryptographicUsageMask::Decrypt)
    .send().unique_identifier;
client.activate(key).send();
auto enc = client.encrypt(key, data).cryptographic_parameters(gcm).send();</code></pre>
    </div>
    <div class="kmip-qpanel" data-lang="c" data-cmd="kmipkit_c-1.6.0 archive + pkg-config --cflags --libs kmipkit" data-href="../guide/c/quickstart.html" data-label="Open C Quickstart">
      <pre><code class="language-c">kmip_options options = KMIP_OPTIONS_INIT;
options.host = "kms.example.com";
options.ca_file = "ca.pem";
kmip_client_connect(&amp;options, &amp;client, &amp;error);
kmip_get_request req = KMIP_GET_REQUEST_INIT;
req.unique_identifier.text = key_id;
kmip_get(client, &amp;req, &amp;resp, &amp;error);
kmip_response_free(&amp;resp);</code></pre>
    </div>
  </div>
</div>

<div class="kmip-stats">
  <div class="kmip-stat"><strong>64 + 5</strong><span>KMIP 2.0 / 2.1 / 3.0 operations</span></div>
  <div class="kmip-stat"><strong>8</strong><span>Native language bindings</span></div>
  <div class="kmip-stat"><strong>0</strong><span>Third-party deps in bindings</span></div>
  <div class="kmip-stat"><strong>Apache-2.0</strong><span>Open-source license</span></div>
</div>

## Why KMIPKit?

<div class="kmip-card-grid">
  <a class="kmip-card" href="../guide/getting-started/what-is-kmip.html">
    <div class="kmip-card-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 2L3 7v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V7l-9-5z"/><path d="M9 12l2 2 4-4"/></svg>
    </div>
    <h3>Complete KMIP Protocol</h3>
    <p>Every KMIP 2.0, 2.1, and 3.0 operation over TTLV, JSON, and XML via direct mTLS or HTTPS, with pools, batches, and automatic reconnect.</p>
  </a>

  <a class="kmip-card" href="../guide/concepts/server-profiles.html">
    <div class="kmip-card-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg>
    </div>
    <h3>Server Profiles &amp; Probe</h3>
    <p>Strict OASIS KMIP by default, plus built-in profiles (Cosmian KMS, Utimaco ESKM), YAML profiles, and <code>kmipkit-probe</code> to auto-detect quirks.</p>
  </a>

  <a class="kmip-card" href="../guide/features/envelope-encryption.html">
    <div class="kmip-card-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>
    </div>
    <h3>Envelope &amp; Field Encryption</h3>
    <p>Fast local AES-256-GCM encryption with KMS-wrapped data keys, zero-reencryption key rotation, JPA / EF Core / SQLAlchemy / Go adapters, and blind indexes.</p>
  </a>

  <a class="kmip-card" href="../guide/features/post-quantum.html">
    <div class="kmip-card-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>
    </div>
    <h3>Post-Quantum &amp; FIPS Ready</h3>
    <p>ML-DSA signatures and ML-KEM key encapsulation over KMIP 3.0, hybrid PQ TLS groups, and tested recipes for OpenSSL FIPS 140, CNSA 2.0, ACM, BSI, and ANSSI.</p>
  </a>

  <a class="kmip-card" href="../guide/tools/crypto-agility.html">
    <div class="kmip-card-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="9" y1="15" x2="15" y2="15"/><line x1="9" y1="11" x2="12" y2="11"/></svg>
    </div>
    <h3>Crypto-Agility Policies</h3>
    <p>External YAML recipes and guardrails with compliance packs (PCI DSS, NIST 800-57, CNSA 2.0, ENS), CBOM inventories, and an optional central policy server.</p>
  </a>

  <a class="kmip-card" href="../guide/tools/cli.html">
    <div class="kmip-card-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
    </div>
    <h3>Complete Ops Ecosystem</h3>
    <p>First-class <code>kmipkit</code> CLI, Terraform provider, Kubernetes Operator &amp; CSI driver, PKCS#11 / OpenSSL provider, and VS Code / JetBrains plugins.</p>
  </a>
</div>

## Pick your language

<div class="kmip-lang-grid">
  <a class="kmip-lang-card" href="../guide/rust/quickstart.html">
    <span class="kmip-lang-name">Rust</span>
    <span class="kmip-lang-meta">Rust 1.94+ &middot; crates.io</span>
  </a>
  <a class="kmip-lang-card" href="../guide/python/quickstart.html">
    <span class="kmip-lang-name">Python</span>
    <span class="kmip-lang-meta">Python 3.10+ &middot; PyPI</span>
  </a>
  <a class="kmip-lang-card" href="../guide/go/quickstart.html">
    <span class="kmip-lang-name">Go</span>
    <span class="kmip-lang-meta">Go 1.24+ &middot; cgo</span>
  </a>
  <a class="kmip-lang-card" href="../guide/java/quickstart.html">
    <span class="kmip-lang-name">Java</span>
    <span class="kmip-lang-meta">Java 22+ &middot; Spring Boot</span>
  </a>
  <a class="kmip-lang-card" href="../guide/csharp/quickstart.html">
    <span class="kmip-lang-name">C# (.NET)</span>
    <span class="kmip-lang-meta">.NET 8+ &middot; ASP.NET Core</span>
  </a>
  <a class="kmip-lang-card" href="../guide/node/quickstart.html">
    <span class="kmip-lang-name">Node.js</span>
    <span class="kmip-lang-meta">Node 22.13+ &middot; TypeScript</span>
  </a>
  <a class="kmip-lang-card" href="../guide/cpp/quickstart.html">
    <span class="kmip-lang-name">C++</span>
    <span class="kmip-lang-meta">C++20 &middot; CMake</span>
  </a>
  <a class="kmip-lang-card" href="../guide/c/quickstart.html">
    <span class="kmip-lang-name">C</span>
    <span class="kmip-lang-meta">C99/C11 &middot; pkg-config</span>
  </a>
</div>
