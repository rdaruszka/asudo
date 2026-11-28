// Test harness for asudo-prompt's password field. Built by tests/test_prompt_binary.py.
//
// Compiles the real prompt source (its main() renamed) and drives the real PromptHud
// with key events on Qt's offscreen platform. Protocol lines the HUD emits go to
// stdout as usual; a JSON report of what was observed goes to stderr.
//
// Usage: prompt_secret_harness submit|cancel|matched|close|destroy [astral]
//        prompt_secret_harness editing|astral-editing

#define main asudo_prompt_main
#include ASUDO_PROMPT_SRC
#undef main

#include <QCoreApplication>
#include <QGuiApplication>
#include <QClipboard>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/mman.h>

namespace {

// The secret lives only in read-only data here and is typed one character at a time,
// so any contiguous copy found in writable memory was made by the code under test.
const char kSecret[] = "Zq7#pW9!xK";
const char16_t kSecret16[] = u"Zq7#pW9!xK";
const char32_t kSecret32[] = U"Zq7#pW9!xK";
// The same with supplementary-plane characters, which take surrogate pairs in UTF-16.
const char kAstral[] = "Zq7\U0001F600pW9\U00010348xK";
const char16_t kAstral16[] = u"Zq7\U0001F600pW9\U00010348xK";
const char32_t kAstral32[] = U"Zq7\U0001F600pW9\U00010348xK";

struct Pattern {
    const void *data;
    size_t len;
};
template <typename C, size_t N>
constexpr Pattern pattern(const C (&s)[N]) { return {s, (N - 1) * sizeof(C)}; }

// The secret being scanned for, in each encoding a copy could take (UTF-8, UTF-16, UTF-32).
Pattern gPatterns[3] = {pattern(kSecret), pattern(kSecret16), pattern(kSecret32)};

// Counts copies of the secret in this process's writable private memory.
int countSecretCopies() {
    std::ifstream maps("/proc/self/maps");
    FILE *mem = std::fopen("/proc/self/mem", "rb");
    if (!mem) return -1;
    const size_t chunk = 1 << 20;
    auto *buf = static_cast<char *>(mmap(nullptr, chunk + 64, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    int found = 0;
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long lo = 0, hi = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%lx-%lx %4s", &lo, &hi, perms) != 3) continue;
        if (perms[0] != 'r' || perms[1] != 'w') continue;
        if (line.find("[vvar") != std::string::npos || line.find("[vsyscall]") != std::string::npos) continue;
        for (unsigned long off = lo; off < hi; off += chunk) {
            // Overlap chunks a little so a copy straddling a boundary is still seen.
            const unsigned long start = off > lo ? off - 32 : off;
            const size_t len = static_cast<size_t>(std::min<unsigned long>(hi, off + chunk) - start);
            if (fseeko(mem, static_cast<off_t>(start), SEEK_SET) != 0) break;
            const size_t got = std::fread(buf, 1, len, mem);
            std::clearerr(mem);
            if (got == 0) break;
            for (const Pattern &pat : gPatterns) {
                for (const void *p = buf; (p = memmem(p, got - (static_cast<const char *>(p) - buf), pat.data, pat.len));
                     p = static_cast<const char *>(p) + 1) {
                    ++found;
                }
            }
        }
    }
    std::fclose(mem);
    explicit_bzero(buf, chunk + 64);
    munmap(buf, chunk + 64);
    return found;
}

void key(QWidget *w, int k, Qt::KeyboardModifiers mods = Qt::NoModifier, const QString &text = {}) {
    QKeyEvent press(QEvent::KeyPress, k, mods, text);
    QCoreApplication::sendEvent(w, &press);
    QKeyEvent release(QEvent::KeyRelease, k, mods, text);
    QCoreApplication::sendEvent(w, &release);
}

void typeChar(QWidget *w, char c) {
    QString text(QChar::fromLatin1(c));
    const int k = QChar::fromLatin1(c).toUpper().unicode();
    key(w, k, QChar::fromLatin1(c).isUpper() ? Qt::ShiftModifier : Qt::NoModifier, text);
    explicit_bzero(text.data(), sizeof(QChar));
}

void typeText(QWidget *w, const char *s) {
    for (; *s; ++s) typeChar(w, *s);
}

// Types one code point the way a keyboard layout without a Qt key code for it does.
void typeCodePoint(QWidget *w, char32_t cp) {
    QString text = QString::fromUcs4(&cp, 1);
    key(w, Qt::Key_unknown, Qt::NoModifier, text);
    explicit_bzero(text.data(), static_cast<size_t>(text.size()) * sizeof(QChar));
}

void typeUcs4(QWidget *w, const char32_t *s) {
    for (; *s; ++s) typeCodePoint(w, *s);
}

// True if the visible control's text (or anything undo can bring back) holds anything but
// filler: the control must never see a typed character.
bool controlLeaks(QLineEdit *edit) {
    auto leaks = [edit]() {
        const QString text = edit->text();
        return std::any_of(text.begin(), text.end(), [](QChar ch) { return ch != QLatin1Char('*'); });
    };
    if (leaks()) return true;
    for (int i = 0; i < 64 && edit->isUndoAvailable(); ++i) {
        edit->undo();
        if (leaks()) return true;
    }
    return false;
}

void flushDeletes() {
    QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
    QCoreApplication::processEvents();
}

int runEditing(PromptHud *hud, QLineEdit *edit) {
    // Each sequence ends with Return; the daemon's "pw_failed" re-arms the field for the next.
    auto submit = [&]() {
        key(edit, Qt::Key_Return);
        hud->handleDaemonStatus(QStringLiteral("pw_failed"), QString());
    };
    typeText(edit, "abc");
    key(edit, Qt::Key_Left);
    key(edit, Qt::Key_Left);
    typeText(edit, "X");
    key(edit, Qt::Key_End);
    key(edit, Qt::Key_Backspace);
    key(edit, Qt::Key_Home);
    key(edit, Qt::Key_Delete);
    submit();

    typeText(edit, "hello");
    key(edit, Qt::Key_A, Qt::ControlModifier);
    typeText(edit, "q");
    submit();

    typeText(edit, "abcd");
    key(edit, Qt::Key_Home);
    key(edit, Qt::Key_Right, Qt::ShiftModifier);
    key(edit, Qt::Key_Right, Qt::ShiftModifier);
    typeText(edit, "Z");
    submit();

    typeText(edit, "ab");
    QGuiApplication::clipboard()->setText(QStringLiteral("XY"));
    key(edit, Qt::Key_V, Qt::ControlModifier);
    submit();

    // Backspace and Delete in the middle remove exactly one character each.
    typeText(edit, "abcdef");
    key(edit, Qt::Key_Left);
    key(edit, Qt::Key_Left);
    key(edit, Qt::Key_Backspace);
    key(edit, Qt::Key_Delete);
    submit();

    // Typing after a failed attempt starts from an empty field.
    typeText(edit, "new");
    submit();

    // Return on an empty field sends nothing.
    submit();

    std::fprintf(stderr, "{\"control_leak\":%s}\n", controlLeaks(edit) ? "true" : "false");
    return 0;
}

// Supplementary-plane characters are one character to the user: every edit treats them whole.
int runAstralEditing(PromptHud *hud, QLineEdit *edit) {
    auto submit = [&]() {
        key(edit, Qt::Key_Return);
        hud->handleDaemonStatus(QStringLiteral("pw_failed"), QString());
    };
    // Backspace removes the whole emoji before the cursor.
    typeUcs4(edit, U"a\U0001F600b");
    key(edit, Qt::Key_Left);
    key(edit, Qt::Key_Backspace);
    submit();

    // Delete removes the whole emoji after the cursor.
    typeUcs4(edit, U"\U0001F600\U0001F601c");
    key(edit, Qt::Key_Home);
    key(edit, Qt::Key_Delete);
    submit();

    // Cursor movement steps over an emoji in one keypress.
    typeUcs4(edit, U"\U0001F600\U0001F601");
    key(edit, Qt::Key_Left);
    typeUcs4(edit, U"m");
    submit();

    // A selection of two characters spans whole emoji and is replaced by what is typed.
    typeUcs4(edit, U"x\U0001F600\U00010348y");
    key(edit, Qt::Key_Home);
    key(edit, Qt::Key_Right);
    key(edit, Qt::Key_Right, Qt::ShiftModifier);
    key(edit, Qt::Key_Right, Qt::ShiftModifier);
    typeUcs4(edit, U"Z");
    submit();

    // Pasted emoji land at the cursor, and later edits still count them as one character each.
    typeUcs4(edit, U"ab");
    key(edit, Qt::Key_Left);
    QGuiApplication::clipboard()->setText(QString::fromUcs4(U"\U0001F600\U0001F601", 2));
    key(edit, Qt::Key_V, Qt::ControlModifier);
    key(edit, Qt::Key_Backspace);
    submit();

    // A lone surrogate is not a character: typing one adds nothing.
    {
        QString lone(QChar(char16_t(0xD83D)));
        key(edit, Qt::Key_unknown, Qt::NoModifier, lone);
        lone = QString(QChar(char16_t(0xDE00)));
        key(edit, Qt::Key_unknown, Qt::NoModifier, lone);
    }
    typeUcs4(edit, U"k");
    submit();

    std::fprintf(stderr, "{\"control_leak\":%s}\n", controlLeaks(edit) ? "true" : "false");
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 2;
    const std::string scenario = argv[1];
    const bool astral = argc == 3 && std::string(argv[2]) == "astral";
    if (argc == 3 && !astral) return 2;
    if (astral) {
        gPatterns[0] = pattern(kAstral);
        gPatterns[1] = pattern(kAstral16);
        gPatterns[2] = pattern(kAstral32);
    }
    QApplication app(argc, argv);
    auto *hud = new PromptHud(
        QStringLiteral("t"),
        QStringLiteral("id"),
        QStringLiteral("/tmp"),
        QStringLiteral("r"),
        QStringLiteral("This command only"),
        false,
        QJsonObject());
    auto *edit = hud->findChild<QLineEdit *>();
    if (!edit) return 3;

    if (scenario == "editing") return runEditing(hud, edit);
    if (scenario == "astral-editing") return runAstralEditing(hud, edit);

    if (astral) {
        typeUcs4(edit, kAstral32);
    } else {
        typeText(edit, kSecret);
    }
    typeChar(edit, 'Q');
    key(edit, Qt::Key_Backspace);
    const bool leakBefore = controlLeaks(edit);
    const int before = countSecretCopies();

    if (scenario == "submit") {
        key(edit, Qt::Key_Return);
    } else if (scenario == "cancel") {
        key(edit, Qt::Key_Escape);
    } else if (scenario == "matched" || scenario == "close") {
        hud->handleDaemonStatus(QString::fromStdString(scenario), QString());
    } else if (scenario == "destroy") {
        delete hud;
        hud = nullptr;
        edit = nullptr;
    } else {
        return 2;
    }
    flushDeletes();
    const bool leakAfter = edit ? controlLeaks(edit) : false;
    const int after = countSecretCopies();
    std::fprintf(stderr, "{\"control_leak_before\":%s,\"control_leak_after\":%s,\"copies_before\":%d,\"copies_after\":%d}\n",
                 leakBefore ? "true" : "false", leakAfter ? "true" : "false", before, after);
    std::fflush(stdout);
    std::_Exit(0);  // skip teardown: what matters is the state right after the action
}
