// Test harness that runs asudo-prompt's real main() on Qt's offscreen platform.
// Built by tests/test_prompt_main.py.
//
// The real main() is compiled unchanged, with two seams that only replace what a headless
// test has no stand-in for:
//   * QGuiApplication::platformName() reports "wayland" (offscreen is otherwise rejected);
//   * the layer-shell probe talks to a fake compositor through WAYLAND_DISPLAY.
// Everything else (init framing, the stdin status loop, PromptHud, its keyboard hold)
// is the production code. Protocol lines go to stdout as usual.
//
// Environment knobs (all optional):
//   HARNESS_TYPE=<ascii>  once the HUD exists, type these characters into the password field
//   HARNESS_SUBMIT=1      then press Return
//   HARNESS_REPORT=1      once the HUD is laid out, write a JSON layout report to stderr
// After typing (and submitting), "HARNESS typed" is written to stderr.

// Every Qt header the prompt uses is parsed before the seam macro below, so only the
// prompt's own uses of QGuiApplication are redirected.
#include <LayerShellQt/Window>

#include <QAbstractScrollArea>
#include <QAbstractTextDocumentLayout>
#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QEvent>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSocketNotifier>
#include <QTextDocument>
#include <QTextEdit>
#include <QTextOption>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>
#include <QWindow>

#include <wayland-client.h>

#include <cstdio>
#include <cstdlib>

struct HarnessWaylandGuiApp : QGuiApplication {
    static QString platformName() { return QStringLiteral("wayland"); }
};

#define QGuiApplication HarnessWaylandGuiApp
#define main asudo_prompt_main
#include ASUDO_PROMPT_SRC
#undef main
#undef QGuiApplication

namespace {

void sendKey(QWidget *w, int k, const QString &text = {}) {
    QKeyEvent press(QEvent::KeyPress, k, Qt::NoModifier, text);
    QCoreApplication::sendEvent(w, &press);
    QKeyEvent release(QEvent::KeyRelease, k, Qt::NoModifier, text);
    QCoreApplication::sendEvent(w, &release);
}

QWidget *findHud() {
    for (QWidget *w : QApplication::topLevelWidgets()) {
        if (w->isVisible() && w->findChild<QLineEdit *>()) return w;
    }
    return nullptr;
}

QJsonObject rectJson(const QRect &r) {
    return QJsonObject{{"x", r.x()}, {"y", r.y()}, {"w", r.width()}, {"h", r.height()}};
}

// What a viewer could see: every text view with its laid-out height against its viewport,
// and every visible label with whether it sits inside a scrolled area.
void writeReport(QWidget *hud) {
    QJsonArray views;
    for (QTextEdit *te : hud->findChildren<QTextEdit *>()) {
        if (!te->isVisible()) continue;
        QJsonArray cues;
        for (QLabel *lbl : te->findChildren<QLabel *>()) {
            if (!lbl->isVisible()) continue;
            cues.append(QJsonObject{
                {"text", lbl->text()},
                {"rect", rectJson(QRect(lbl->mapTo(te, QPoint(0, 0)), lbl->size()))},
            });
        }
        const QWidget *vp = te->viewport();
        views.append(QJsonObject{
            {"text", te->toPlainText()},
            {"doc_height", te->document()->size().height()},
            {"viewport", rectJson(QRect(vp->mapTo(te, QPoint(0, 0)), vp->size()))},
            {"height", te->height()},
            {"line_spacing", QFontMetrics(te->font()).lineSpacing()},
            {"scroll_max", te->verticalScrollBar()->maximum()},
            {"cues", cues},
        });
    }
    QJsonArray labels;
    for (QLabel *lbl : hud->findChildren<QLabel *>()) {
        if (!lbl->isVisible() || lbl->text().isEmpty()) continue;
        bool scrolled = false;
        for (QWidget *p = lbl->parentWidget(); p && p != hud; p = p->parentWidget()) {
            if (qobject_cast<QAbstractScrollArea *>(p)) scrolled = true;
        }
        labels.append(QJsonObject{{"text", lbl->text()}, {"in_scroll_area", scrolled}});
    }
    const QJsonObject report{{"views", views}, {"labels", labels}};
    std::fprintf(stderr, "HARNESS report %s\n", QJsonDocument(report).toJson(QJsonDocument::Compact).constData());
    std::fflush(stderr);
}

void startHarness() {
    const char *typeText = std::getenv("HARNESS_TYPE");
    const bool submit = std::getenv("HARNESS_SUBMIT") != nullptr;
    const bool report = std::getenv("HARNESS_REPORT") != nullptr;
    if (!typeText && !report) return;
    auto *poll = new QTimer(qApp);
    QObject::connect(poll, &QTimer::timeout, qApp, [poll, typeText, submit, report]() {
        QWidget *hud = findHud();
        if (!hud) return;
        poll->stop();
        poll->deleteLater();
        // Let pending layout and resize events settle first.
        QTimer::singleShot(200, qApp, [hud, typeText, submit, report]() {
            if (report) writeReport(hud);
            if (typeText) {
                QLineEdit *edit = hud->findChild<QLineEdit *>();
                for (const char *c = typeText; *c; ++c) {
                    sendKey(edit, QChar::fromLatin1(*c).toUpper().unicode(), QString(QChar::fromLatin1(*c)));
                }
                if (submit) sendKey(edit, Qt::Key_Return);
                std::fprintf(stderr, "HARNESS typed\n");
                std::fflush(stderr);
            }
        });
    });
    poll->start(20);
}

} // namespace

Q_COREAPP_STARTUP_FUNCTION(startHarness)

int main(int argc, char **argv) { return asudo_prompt_main(argc, argv); }
