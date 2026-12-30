# 한국어 용어집

한국어 문서에서 각 용어를 어떻게 쓰는지 정한 문서입니다. 같은 영어 단어는
모든 페이지에서 같은 한국어로 옮깁니다. 모든 언어에 공통인 규칙은
[Translating](../../translating.md)에 있습니다. 여기에 없는 용어가 필요하면
같은 변경에서 추가합니다.

## 문체

- 설명은 "-합니다", 독자에게 시키는 말은 "-하세요"로 씁니다. "-하십시오"와
  "-해요"는 쓰지 않습니다.
- 문장은 짧게 씁니다. 긴 영어 문장은 두 문장으로 나눕니다.
- 영어의 수동태와 "그것", "당신"은 옮기지 않습니다. 주어가 분명하면
  생략하고, 꼭 필요할 때만 "사용자"나 "프로그램"을 주어로 씁니다. *your
  server*는 "사용 중인 서버"나 그냥 "서버"입니다.
- 제목은 명사나 "-하기"로 끝내고 마침표를 찍지 않습니다. 영어 제목이
  질문이면 명사형으로 바꿉니다("오류의 출처").
- 표의 칸은 영어가 한 단어면 명사로, 문장이면 "-합니다"로 씁니다.
- 외래어는 외래어 표기법을 따릅니다: 디렉터리, 애플리케이션, 메시지, 릴리스,
  프로필. "디렉토리", "어플리케이션", "메세지", "릴리즈", "프로파일"은 쓰지
  않습니다.
- 숫자와 단위는 영어 그대로 둡니다: 1.5.0, 200 ms, 5696. "from 1.3.0 on"은
  "1.3.0부터"입니다.
- *may*는 "-할 수 있습니다", *must*는 "-해야 합니다", *should*는 "-하는 것이
  좋습니다"입니다. 서로 바꾸지 않습니다. 경고에서는 이 차이가 키를 지킵니다.
- *does not have to*, *need not*, *never has to*는 "-할 필요가 없습니다"이고,
  *must not*은 "-해서는 안 됩니다"입니다. 앞의 것은 허용하고 뒤의 것은
  금지합니다.
- *only*는 "-만"이나 "-할 때만"으로 반드시 옮깁니다. 빠뜨리기 쉬운 단어입니다.

영어와 비교할 때 틀리기 쉬운 것:

- ***Destroy*는 "파기", *Revoke*는 "폐기"입니다.** 두 말은 비슷해 보이지만
  다른 작업입니다. 파기한 키는 되살릴 수 없습니다. 폐기한 키는 서버에 남아
  있습니다. 영어의 *delete*(삭제), *erase*(지우기), *remove*(제거)도 이 둘로
  옮기지 않습니다.
- *encrypt*는 "암호화", *decrypt*는 "복호화"입니다. "해독"은 쓰지 않습니다.
- *in the clear*는 "평문으로"입니다. *plaintext*도 "평문"이고, *ciphertext*는
  "암호문"입니다. *passphrase*를 "암호문구"로 쓰면 암호문과 헷갈리므로
  "패스프레이즈"로 씁니다.
- *password*는 "비밀번호"입니다. "암호"는 *cryptography*, *cipher*에만
  씁니다.
- *refuse*는 "거부"이고 *fail*은 "실패"입니다. 거부한 쪽은 아무것도 하지
  않았고, 실패한 쪽은 무언가 했을 수도 있습니다.
- 조사는 소리 나는 대로 붙입니다: KMIP는, KMS는, TLS는, HSM은, OpenSSL은,
  C#은, C++는, Node.js는, *Create*는, *Get*은, *Sign*은. 영어 이름에
  "은(는)"을 쓰지 않습니다. 코드 이름만 다른 문장을 복사해서 채웠다면
  조사를 다시 확인합니다(`crl_file`은, `signature_algorithms`는).
- 굵은 글씨나 기울임이 괄호, 따옴표, 마침표, 코드로 끝나고 바로 뒤에 조사가
  오면 Markdown이 `**`를 그대로 보여 줍니다. 괄호를 굵은 글씨 밖으로 빼거나,
  조사까지 굵게 하거나, 뒤에 빈칸이 오도록 문장을 바꿉니다.
- 범위에 `~`를 쓰지 않습니다. 한 문단에 두 번 나오면 취소선이 됩니다. "2.0부터
  3.0까지"나 "2.0-3.0"으로 씁니다.

## 영어로 두는 것

| 용어 | 이유 |
|---|---|
| 대문자로 시작하는 기울임: *Create*, *Unique Identifier*, *Active* | KMIP 표준의 이름입니다. 명세, 트레이스, 오류에 이 이름 그대로 나옵니다. |
| KMIP 프로필의 이름: Baseline Client, Tape Library Client | 명세에 있는 이름입니다. |
| `코드`로 쓴 모든 것, 명령, 설정 이름, 오류 문구 | 프로그램이 출력한 그대로 찾을 수 있어야 합니다. |
| KMS, HSM, TTLV, TLS, mTLS, PKCS#11, JWT, JWK Set, KEM, MAC, IV, PEM, CRL, CBOM, KAD | 한국어 문서에서도 이렇게 씁니다. |
| README, pull request, CI, feature(Cargo의 것), Task(C#의 것), future(C++의 것), Promise | 개발자가 영어로 쓰고 영어로 검색합니다. |
| Rust, Java, Spring Boot, Terraform 등 언어와 제품의 이름 | 고유 이름입니다. |
| Eviden KMS, *formerly Cosmian KMS* | 페이지에서 처음 나올 때 "Eviden KMS(구 Cosmian KMS)", 그다음부터 "Eviden KMS"로 씁니다. 버전은 괄호 뒤에 둡니다: "Eviden KMS(구 Cosmian KMS) 5.31.0은". 코드 안의 `Cosmian KMS`는 그대로 둡니다. |

영어로만 있는 페이지로 가는 사이드바의 링크에는 끝에 "(영어)"를 붙입니다.
변경 이력과 결정 기록은 수가 많아서 붙이지 않습니다. 결정 기록의 제목은 영어로
둡니다.

## 용어

| 영어 | 한국어 |
|---|---|
| activate, active | 활성화, 활성 |
| agree on (a version, a group) | 협상하다 |
| algorithm | 알고리즘 |
| answer (noun, verb) | 응답, 응답하다 |
| application | 애플리케이션 |
| approved (FIPS 140) | 승인된 |
| archive, archived (*Archive*) | 보관 처리하다, 보관 처리된 |
| argument | 인수 |
| arm (of a `match`) | 갈래 |
| asynchronous, synchronous | 비동기, 동기 |
| attacker | 공격자 |
| attestation | 증명(attestation) |
| attribute | 속성 |
| audit | 감사 |
| authentication tag | 인증 태그 |
| authority (that signs certificates) | 인증 기관 |
| backup | 백업 |
| barcode, cartridge (of a tape) | 바코드, 카트리지 |
| batch, batch item | 배치, 배치 항목 |
| binding | 바인딩 |
| blind index | 블라인드 인덱스 |
| blocking | 블로킹 |
| breaking change | 호환되지 않는 변경 |
| buffer | 버퍼 |
| build | 빌드 |
| C ABI | C ABI |
| call | 호출 |
| callback | 콜백 |
| central server | 중앙 서버 |
| certificate, client certificate | 인증서, 클라이언트 인증서 |
| changelog | 변경 이력 |
| check | 확인, 확인하다; 자동으로 하는 것은 "검사" |
| cipher suite | 암호 스위트 |
| ciphertext, plaintext | 암호문, 평문 |
| claim (of a server) | 지원한다고 밝힌 내용 |
| client | 클라이언트 |
| cloud | 클라우드 |
| column, row, database | 컬럼, 행, 데이터베이스 |
| command, command line | 명령, 명령줄 |
| compromise (the reason of a *Revoke*) | 침해 |
| configuration (of a program) | 구성 |
| connection | 연결 |
| constraints (*Set Constraints*) | 제약 |
| correlation value | 상관 값 |
| crate | 크레이트 |
| credential | 자격 증명 |
| critical (a *Message Extension*) | 필수(critical) |
| crypto-agility | 암호 민첩성 |
| cryptography | 암호, 암호 기능 |
| data key | 데이터 키 |
| default, by default | 기본값, 기본적으로 |
| dependency | 의존성 |
| deprecated | 사용 중단 예정 |
| derive (a key) | 파생 |
| destroy | 파기 |
| diagnostics | 진단 |
| directory, folder | 디렉터리, 폴더 |
| drift | 드리프트 |
| driver | 드라이버 |
| drop (a value, in Rust) | 드롭 |
| encoding | 인코딩 |
| encrypt, decrypt | 암호화, 복호화 |
| encrypted column | 암호화된 컬럼 |
| enforce (a policy) | 강제하다 |
| envelope, envelope encryption | 봉투, 봉투 암호화 |
| environment variable | 환경 변수 |
| erase, overwrite (a secret) | 지우기, 덮어쓰기 |
| error, error kind | 오류, 오류 종류 |
| event, event loop | 이벤트, 이벤트 루프 |
| evidence | 근거 |
| exit status | 종료 코드 |
| expire, expiry; end (a certificate, a lease) | 만료되다, 만료 |
| exporter | 익스포터 |
| failure, to fail | 실패, 실패하다 |
| fake server; test server | 테스트 서버 |
| feature (of the library; of Cargo) | 기능; feature |
| field | 필드 |
| file | 파일 |
| finding (of a review) | 발견 사항 |
| fingerprint (of a value) | 지문 |
| flag (that a program sets) | 플래그 |
| front end (of an HSM) | 프런트엔드 |
| gauge, histogram, span | 게이지, 히스토그램, 스팬 |
| guard (of crypto-agility) | 가드 |
| guide | 가이드 |
| handler | 핸들러 |
| handshake | 핸드셰이크 |
| harmless | 해가 없는 |
| header | 헤더 |
| health, health check | 상태 확인 |
| hint | 힌트 |
| hook, request hook | 훅, 요청 훅 |
| identifier | 식별자 |
| idle (a connection) | 유휴 |
| in flight | 처리 중인 |
| integer, enumeration, structure | 정수, 열거형, 구조체 |
| inventory | 인벤토리 |
| item (of a message; of a list) | 항목 |
| journal | 저널 |
| key block | 키 블록 |
| key exchange, key exchange group | 키 교환, 키 교환 그룹 |
| key manager, key management server | 키 관리 서버 |
| key material | 키 자료 |
| key, key pair | 키, 키 쌍 |
| known gap | 아직 없는 기능 |
| lease | 리스 |
| ledger (of the probe) | 생성 기록 |
| library, shared library | 라이브러리, 공유 라이브러리 |
| lifetime; life of a key | 수명; 키의 수명 주기 |
| listener | 리스너 |
| lock | 잠금 |
| log | 로그 |
| managed object | 관리 객체 |
| mask, usage mask | 마스크, 사용 마스크 |
| measure, measured | 측정 |
| memory, stack, heap | 메모리, 스택, 힙 |
| message | 메시지 |
| migrate, migration (of crypto-agility: another algorithm) | 마이그레이션 (다른 서버로 키를 옮기는 "이전"과 다름) |
| namespace | 네임스페이스 |
| module | 모듈 |
| mutual TLS | 상호 TLS |
| nesting | 중첩 |
| nonce | 논스 |
| object | 객체 |
| old (identifier, server), in a transfer | 기존 (이전(移轉)과 헷갈리므로 "이전"을 쓰지 않음); 다른 곳에서는 "이전" |
| on, off | 켜짐, 꺼짐 |
| operation | 작업 |
| operator (of Kubernetes) | 오퍼레이터 |
| option, setting | 옵션, 설정 |
| outcome, result | 결과 |
| package | 패키지 |
| padding | 패딩 |
| parameter | 매개변수 |
| passphrase, password | 패스프레이즈, 비밀번호 |
| payload | 페이로드 |
| peer, end (of a connection) | 상대방, 한쪽 끝 |
| plain, in the clear | 평문으로 |
| plugin | 플러그인 |
| policy | 정책 |
| pool | 풀 |
| post-quantum | 양자 내성 |
| preview (a request) | 미리 보기 |
| a program in production | 운영 중인 프로그램 |
| private key, public key | 개인 키, 공개 키 |
| probe | 프로브 |
| program | 프로그램 |
| protect | 보호 |
| provider | 프로바이더 |
| proxy, balancer | 프록시, 로드 밸런서 |
| publish (a package, a JWK Set) | 게시 |
| push (an object, *Put*) | 보내다 |
| random bytes | 난수 바이트 |
| raw tree, raw message | 원시 트리, 원시 메시지 |
| receipt (of a batch) | 접수 번호 |
| recipe | 레시피 |
| refinements (of a shortcut) | 세부 지정 |
| refuse, reject | 거부 |
| rehearsal | 모의 실행 |
| release | 릴리스; "릴리스하다" |
| renew | 갱신 |
| replace | 바꾸다, 대체하다 |
| report | 보고서 |
| request, response | 요청, 응답 |
| request form (as opposed to a shortcut) | 요청 형식 |
| retire (a key; an algorithm) | 사용 종료; 퇴출 |
| retry | 재시도 |
| revocation list | 폐기 목록 |
| revoke | 폐기 |
| rewrap | 다시 래핑 |
| role | 역할 |
| rotate, rotation | 교체 |
| round trip | 왕복 |
| run (of the probe; of a transfer) | 실행 |
| runtime | 런타임 |
| sample | 샘플 |
| schema, snippet | 스키마, 스니펫 |
| script | 스크립트 |
| seal, open (an envelope) | 봉인하다, 열다 |
| sealed data | 봉인한 데이터 |
| secret | 시크릿 |
| serial (of a policy) | 일련번호 |
| server | 서버 |
| a server for tests; a laboratory server | 테스트용 서버; 실험용 서버 |
| server profile | 서버 프로필 |
| session (of TLS); to offer, to reuse a session | 세션; 제시하다, 재사용하다 |
| shared secret | 공유 비밀 |
| shortcut | 단축 호출 |
| sign, signature, verify | 서명하다, 서명, 검증하다 |
| signature algorithm | 서명 알고리즘 |
| source, target (of a transfer) | 원본, 대상 |
| specification, standard (KMIP); standard (PCI DSS, ENS: rules to follow) | 명세, 표준; 보안 표준 |
| spelling, form | 표기, 형식 |
| split key, share | 분할 키, 조각 |
| state | 상태 |
| state (of Terraform); status (of Kubernetes) | 상태(state); 상태(status) |
| store (of policies) | 저장소 |
| stream | 스트림 |
| suite (of the envelope; of tests) | 스위트; 테스트 모음 |
| to share (a file, a certificate) | 함께 쓰다 |
| two signatures (of crypto-agility) | 이중 서명 |
| supply chain | 공급망 |
| support, to take (what a server does) | 지원하다 |
| tag (of KMIP; of Git) | 태그 |
| tape, tape drive | 테이프, 테이프 드라이브 |
| template | 템플릿 |
| tenant | 테넌트 |
| test, test vector; to try (a server) | 테스트, 테스트 벡터; 시험하다 |
| thread, thread-safe | 스레드, 스레드 안전 |
| threat model | 위협 모델 |
| throwaway certificates | 한 번 쓰고 버리는 인증서 |
| timeout | 타임아웃 |
| to accept (a listener) | 연결을 수락하다 |
| to be issued again | 다시 발급되다 |
| to keep (a record; a key) | 남기다; 보관하다 |
| token, ticket | 토큰, 티켓 |
| trace; to trace, tracing | 트레이스; 추적 |
| transcript (of the probe) | 교환 기록 |
| transfer, to move (keys to another server) | 이전 |
| transport | 전송 방식; 코드의 타입이면 "전송 계층" |
| trust | 신뢰 |
| tunnel | 터널 |
| upgrade | 업그레이드 |
| usage limits | 사용 한도 |
| validated module (FIPS 140) | 검증된 모듈 |
| vendor, vendor extension | 벤더, 벤더 확장 |
| verification (of a server) | 검증 |
| warning (the block) | 경고 |
| wheel | 휠 |
| workflow | 워크플로 |
| wrap, unwrap, wrapped key | 래핑, 언래핑, 래핑된 키 |
| wrapping key | 래핑 키 |
