#pragma once

#include <cstdlib>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <kmipkit/kmipkit.hpp>

namespace kmipkit::test {

/// The reason of the keys that a test retires.
inline Item no_longer_used() {
    return Structures::revocation_reason(spec::RevocationReasonCode::CessationOfOperation);
}

struct AssertionFailed : std::runtime_error {
    using std::runtime_error::runtime_error;
};

#define KMIP_CHECK(cond)                                                               \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            throw ::kmipkit::test::AssertionFailed(                                    \
                std::string(__FILE__) + ":" + std::to_string(__LINE__) +               \
                ": assertion failed: " #cond);                                         \
        }                                                                              \
    } while (0)

#define KMIP_CHECK_EQ(a, b)                                                            \
    do {                                                                               \
        if (!((a) == (b))) {                                                           \
            throw ::kmipkit::test::AssertionFailed(                                    \
                std::string(__FILE__) + ":" + std::to_string(__LINE__) +               \
                ": expected " #a " == " #b);                                           \
        }                                                                              \
    } while (0)

/// The error `body` throws, of the class and the kind expected.
template <typename Expected = LibraryError, typename Body>
Expected error_of(Body&& body, ErrorKind kind = ErrorKind::InvalidArgument) {
    try {
        body();
    } catch (const Expected& ex) {
        if (ex.kind() != kind) {
            throw AssertionFailed(std::string("an error of another kind: ") + ex.what());
        }
        return ex;
    }
    throw AssertionFailed("no error was thrown");
}

/// A transport that answers in the process what `handler` says.
class LoopBack : public CustomTransport {
public:
    explicit LoopBack(Handler handler = {}) : handler_(std::move(handler)) {}
    std::vector<std::uint8_t> exchange(std::span<const std::uint8_t> request) override {
        return respond(handler_, request).response;
    }

private:
    Handler handler_;
};

inline QueryRequest query_operations() {
    QueryRequest query{};
    query.query_functions = {spec::QueryFunction::QueryOperations};
    return query;
}

inline std::vector<std::uint8_t> read_file_bytes(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("cannot read file: " + path.string());
    }
    return std::vector<std::uint8_t>(
        std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

inline std::string find_test_server_binary() {
    if (const char* env = std::getenv("KMIPKIT_TEST_SERVER"); env != nullptr && *env != '\0') {
        return std::string(env);
    }
    std::filesystem::path dir = std::filesystem::current_path();
#ifdef _WIN32
    const char* exe = "kmipkit-test-server.exe";
#else
    const char* exe = "kmipkit-test-server";
#endif
    for (int i = 0; i < 8; ++i) {
        for (const char* profile : {"debug", "release"}) {
            auto cand = dir / "target" / profile / exe;
            if (std::filesystem::exists(cand)) {
                return cand.string();
            }
        }
        if (!dir.has_parent_path() || dir == dir.parent_path()) {
            break;
        }
        dir = dir.parent_path();
    }
    throw std::runtime_error(
        "kmipkit-test-server not found; run `cargo build -p kmipkit-test-server` or set KMIPKIT_TEST_SERVER");
}

class TestServer {
public:
    std::uint16_t port{0};
    std::uint16_t https_port{0};
    std::uint16_t echo_port{0};
    std::uint16_t unreadable_port{0};
    std::uint16_t other_identifier_port{0};
    std::vector<std::uint16_t> identity_ports{};
    std::uint16_t forgets_output_port{0};
    std::filesystem::path dir{};

    static TestServer start() {
        TestServer s;
        const std::string bin = find_test_server_binary();
        s.dir = std::filesystem::temp_directory_path() /
            ("kmipkit-cpp-test-" + std::to_string(
#ifdef _WIN32
                GetCurrentProcessId()
#else
                getpid()
#endif
            ) + "-" + std::to_string(next_id()));
        // `stop` removes it: one that was there, of a process of the same number, is not its own.
        const std::filesystem::path name = s.dir;
        for (int again = 1; !std::filesystem::create_directory(s.dir); ++again) {
            s.dir = name.string() + "-" + std::to_string(again);
        }

        std::vector<std::string> identities = {
            "cosmian|Cosmian KMS|5.30.0",
            "cosmian|Cosmian KMS|5.31.0",
            "acme|Acme KMS|1.0.0",
            "example|Example KMS|1.2.0",
        };

#ifdef _WIN32
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        HANDLE out_r = nullptr, out_w = nullptr;
        HANDLE in_r = nullptr, in_w = nullptr;
        if (!CreatePipe(&out_r, &out_w, &sa, 0) || !CreatePipe(&in_r, &in_w, &sa, 0)) {
            throw std::runtime_error("CreatePipe failed");
        }
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);

        std::string cmd = "\"" + bin + "\" \"" + s.dir.string() +
            "\" --echo --unreadable --other-identifier --forgets-output";
        for (const auto& id : identities) {
            cmd += " --identity \"" + id + "\"";
        }
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_r;
        si.hStdOutput = out_w;
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        PROCESS_INFORMATION pi{};
        if (!CreateProcessA(nullptr, cmd.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi)) {
            CloseHandle(out_r); CloseHandle(out_w); CloseHandle(in_r); CloseHandle(in_w);
            throw std::runtime_error("CreateProcess failed for kmipkit-test-server");
        }
        CloseHandle(out_w);
        CloseHandle(in_r);
        CloseHandle(pi.hThread);
        s.proc_ = pi.hProcess;
        s.out_pipe_ = out_r;
        s.in_pipe_ = in_w;
#else
        int out_pipe[2]{-1, -1};
        int in_pipe[2]{-1, -1};
        const auto failed = [&](const char* what) {
            for (const int fd : {out_pipe[0], out_pipe[1], in_pipe[0], in_pipe[1]}) {
                if (fd >= 0) close(fd);
            }
            throw std::runtime_error(what);
        };
        // With a standard descriptor closed, a pipe would take its number.
        for (const int fd : {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO}) {
            if (fcntl(fd, F_GETFD) < 0 && open("/dev/null", O_RDWR) < 0) {
                throw std::runtime_error("a standard descriptor is closed");
            }
        }
        if (pipe(out_pipe) != 0 || pipe(in_pipe) != 0) {
            failed("pipe() failed");
        }
        pid_t pid = fork();
        if (pid < 0) {
            failed("fork() failed");
        }
        if (pid == 0) {
            dup2(in_pipe[0], STDIN_FILENO);
            dup2(out_pipe[1], STDOUT_FILENO);
            close(in_pipe[0]);
            close(in_pipe[1]);
            close(out_pipe[0]);
            close(out_pipe[1]);
            std::vector<std::string> args = {
                bin, s.dir.string(), "--echo", "--unreadable", "--other-identifier",
                "--forgets-output",
            };
            for (const auto& id : identities) {
                args.push_back("--identity");
                args.push_back(id);
            }
            std::vector<char*> argv;
            argv.reserve(args.size() + 1);
            for (auto& a : args) argv.push_back(a.data());
            argv.push_back(nullptr);
            execv(bin.c_str(), argv.data());
            _exit(127);
        }
        close(in_pipe[0]);
        close(out_pipe[1]);
        s.pid_ = pid;
        s.out_fd_ = out_pipe[0];
        s.in_fd_ = in_pipe[1];
#endif

        const std::string ready = s.read_line();
        if (ready.rfind("ready ", 0) != 0) {
            throw std::runtime_error("test server did not start: " + ready);
        }
        std::istringstream iss(ready.substr(6));
        iss >> s.port >> s.https_port;

        s.echo_port = s.read_port_line("echo ");
        s.unreadable_port = s.read_port_line("unreadable ");
        s.other_identifier_port = s.read_port_line("other-identifier ");
        for (std::size_t i = 0; i < identities.size(); ++i) {
            s.identity_ports.push_back(s.read_port_line("identity "));
        }
        s.forgets_output_port = s.read_port_line("forgets-output ");
        return s;
    }

    TestServer(const TestServer&) = delete;
    TestServer& operator=(const TestServer&) = delete;

    TestServer(TestServer&& o) noexcept
        : port(o.port),
          https_port(o.https_port),
          echo_port(o.echo_port),
          unreadable_port(o.unreadable_port),
          other_identifier_port(o.other_identifier_port),
          identity_ports(std::move(o.identity_ports)),
          forgets_output_port(o.forgets_output_port),
          dir(std::move(o.dir)),
#ifdef _WIN32
          proc_(o.proc_), out_pipe_(o.out_pipe_), in_pipe_(o.in_pipe_)
#else
          pid_(o.pid_), out_fd_(o.out_fd_), in_fd_(o.in_fd_)
#endif
    {
#ifdef _WIN32
        o.proc_ = nullptr; o.out_pipe_ = nullptr; o.in_pipe_ = nullptr;
#else
        o.pid_ = -1; o.out_fd_ = -1; o.in_fd_ = -1;
#endif
    }

    ~TestServer() noexcept { stop(); }

    void stop() noexcept {
#ifdef _WIN32
        if (in_pipe_) { CloseHandle(in_pipe_); in_pipe_ = nullptr; }
        if (out_pipe_) { CloseHandle(out_pipe_); out_pipe_ = nullptr; }
        if (proc_) {
            TerminateProcess(proc_, 0);
            WaitForSingleObject(proc_, 3000);
            CloseHandle(proc_);
            proc_ = nullptr;
        }
#else
        if (in_fd_ >= 0) { close(in_fd_); in_fd_ = -1; }
        if (out_fd_ >= 0) { close(out_fd_); out_fd_ = -1; }
        if (pid_ > 0) {
            kill(pid_, SIGTERM);
            int status = 0;
            waitpid(pid_, &status, 0);
            pid_ = -1;
        }
#endif
        if (!dir.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
            dir.clear();
        }
    }

    ClientOptions tls_options(std::uint16_t p = 0) const {
        ClientOptions opts{};
        opts.host = "127.0.0.1";
        opts.port = p == 0 ? port : p;
        opts.server_name = "localhost";
        opts.ca_file = (dir / "ca.pem").string();
        opts.certificate_file = (dir / "client.pem").string();
        opts.key_file = (dir / "client.key").string();
        return opts;
    }

    ClientOptions https_options(Encoding enc = Encoding::Ttlv) const {
        ClientOptions opts = tls_options(https_port);
        opts.https = true;
        opts.encoding = enc;
        return opts;
    }

    std::string ask_server(const std::string& command) {
        write_line(command);
        return read_line();
    }

private:
    TestServer() = default;

    static int next_id() {
        static int counter = 0;
        return ++counter;
    }

    std::string read_line() {
        std::string line;
        char c = 0;
        while (true) {
#ifdef _WIN32
            DWORD n = 0;
            if (!ReadFile(out_pipe_, &c, 1, &n, nullptr) || n == 0) break;
#else
            ssize_t n = ::read(out_fd_, &c, 1);
            if (n <= 0) break;
#endif
            if (c == '\n') break;
            if (c != '\r') line.push_back(c);
        }
        return line;
    }

    void write_line(const std::string& line) {
        std::string full = line + "\n";
#ifdef _WIN32
        DWORD written = 0;
        WriteFile(in_pipe_, full.data(), static_cast<DWORD>(full.size()), &written, nullptr);
#else
        const ssize_t ignored = ::write(in_fd_, full.data(), full.size());
        (void)ignored;
#endif
    }

    std::uint16_t read_port_line(const std::string& prefix) {
        const std::string line = read_line();
        if (line.rfind(prefix, 0) != 0) {
            throw std::runtime_error("expected '" + prefix + "...', got: " + line);
        }
        return static_cast<std::uint16_t>(std::stoi(line.substr(prefix.size())));
    }

#ifdef _WIN32
    HANDLE proc_{nullptr};
    HANDLE out_pipe_{nullptr};
    HANDLE in_pipe_{nullptr};
#else
    pid_t pid_{-1};
    int out_fd_{-1};
    int in_fd_{-1};
#endif
};

inline int run_suite(
    const std::string& suite_name,
    const std::vector<std::pair<std::string, std::function<void()>>>& tests) {
    int failed = 0;
    for (const auto& [name, fn] : tests) {
        try {
            fn();
            std::cout << "[PASS] " << suite_name << "::" << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << suite_name << "::" << name << ": " << ex.what() << '\n';
            ++failed;
        } catch (...) {
            std::cerr << "[FAIL] " << suite_name << "::" << name << ": unknown exception\n";
            ++failed;
        }
    }
    return failed == 0 ? 0 : 1;
}

/// Sets a variable of the environment, for the programs run from here.
inline void set_variable(const char* name, const std::string& value) {
#ifdef _WIN32
    _putenv_s(name, value.c_str());
#else
    setenv(name, value.c_str(), 1);
#endif
}

/// What the program prints, which must succeed.
inline std::string output_of(const std::string& program) {
#ifdef _WIN32
    // cmd takes off the first and the last quote.
    std::FILE* const out = _popen(("\"\"" + program + "\"\"").c_str(), "r");
#else
    std::FILE* const out = popen(("\"" + program + "\"").c_str(), "r");
#endif
    KMIP_CHECK(out != nullptr);
    std::string printed;
    for (int next = std::fgetc(out); next != EOF; next = std::fgetc(out)) {
        if (next != '\r') {
            printed += static_cast<char>(next);
        }
    }
#ifdef _WIN32
    const int status = _pclose(out);
#else
    const int status = pclose(out);
#endif
    if (status != 0) {
        throw AssertionFailed("the example failed:\n" + printed);
    }
    return printed;
}

/// The variables of the examples, for the server of `server` at `port`.
inline void name_server(const TestServer& server, const std::string& port) {
    set_variable("KMIP_HOST", "localhost");
    set_variable("KMIP_PORT", port);
    set_variable("KMIP_CA", (server.dir / "ca.pem").string());
    set_variable("KMIP_CERT", (server.dir / "client.pem").string());
    set_variable("KMIP_KEY", (server.dir / "client.key").string());
}

/// An Active pair: its private and its public key.
inline std::pair<std::string, std::string> pair_of(
    Client& client, spec::CryptographicAlgorithm algorithm, std::int32_t length) {
    CreateKeyPairRequest request{};
    request.common_attributes = Attributes{}.cryptographic_algorithm(algorithm);
    if (length > 0) {
        request.common_attributes->cryptographic_length(length);
    }
    request.private_key_attributes = Attributes{}.usage(
        spec::CryptographicUsageMask::Sign | spec::CryptographicUsageMask::Decrypt);
    request.public_key_attributes = Attributes{}.usage(
        spec::CryptographicUsageMask::Verify | spec::CryptographicUsageMask::Encrypt);
    const auto made = client.create_key_pair(request);
    client.activate(made.private_key_unique_identifier).send();
    client.activate(made.public_key_unique_identifier).send();
    return {made.private_key_unique_identifier.text, made.public_key_unique_identifier.text};
}

template <typename Function>
void refused(ErrorKind kind, Function function) {
    try {
        function();
    } catch (const Error& error) {
        KMIP_CHECK(error.kind() == kind);
        return;
    }
    throw AssertionFailed("it was not refused");
}

} // namespace kmipkit::test
