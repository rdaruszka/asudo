// asudo-prompt: Native Wayland top-center authentication HUD (Qt6 + LayerShellQt)
//
// Communicates with asudo-daemon over private stdin/stdout NDJSON:
//   stdin  -> {"type":"init","thread":"...","command":"...","reason":"...","fprint":true}
//   stdin  -> {"type":"status","state":"matched"|"retry"|"pw_failed"|"close"}
//   stdout <- {"type":"password","value":"..."}
//   stdout <- {"type":"cancel"}

#include <LayerShellQt/Window>

#include <QApplication>
#include <QColor>
#include <QEvent>
#include <QFontDatabase>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>
#include <QSocketNotifier>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <cmath>
#include <cstdio>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <unistd.h>

namespace {

void emitJson(const QJsonObject &obj) {
    QByteArray line = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    line.append('\n');
    ssize_t written = ::write(STDOUT_FILENO, line.constData(), static_cast<size_t>(line.size()));
    (void)written;
}

QString escapeHtml(const QString &s) {
    QString out;
    out.reserve(s.size() + 16);
    for (QChar ch : s) {
        if (ch == '&') out += QStringLiteral("&amp;");
        else if (ch == '<') out += QStringLiteral("&lt;");
        else if (ch == '>') out += QStringLiteral("&gt;");
        else if (ch == '"') out += QStringLiteral("&quot;");
        else out += ch;
    }
    return out;
}

// Highlight binary token bold and flag tokens subtly muted using the live system palette.
QString formatCommandHtml(const QString &cmd, const QColor &fg, const QColor &muted) {
    const QString fgHex = fg.name(QColor::HexRgb);
    const QString mutedHex = muted.name(QColor::HexRgb);

    QString out;
    int i = 0;
    const int n = cmd.size();
    bool firstToken = true;

    while (i < n) {
        if (cmd[i].isSpace()) {
            out += cmd[i];
            ++i;
            continue;
        }
        int start = i;
        QChar quote = QChar(0);
        while (i < n) {
            QChar c = cmd[i];
            if (!quote.isNull()) {
                if (c == quote) quote = QChar(0);
                ++i;
            } else if (c == '\'' || c == '"') {
                quote = c;
                ++i;
            } else if (c.isSpace()) {
                break;
            } else {
                ++i;
            }
        }
        const QString tok = cmd.mid(start, i - start);
        const QString esc = escapeHtml(tok);
        if (firstToken) {
            out += QStringLiteral("<span style=\"font-weight:600;color:%1;\">%2</span>").arg(fgHex, esc);
            firstToken = false;
        } else if (tok.startsWith('-')) {
            out += QStringLiteral("<span style=\"color:%1;\">%2</span>").arg(mutedHex, esc);
        } else {
            out += QStringLiteral("<span style=\"color:%1;\">%2</span>").arg(fgHex, esc);
        }
    }
    return out;
}

class FingerprintWidget : public QWidget {
public:
    enum class State { Armed, Matched, Error, Disabled };

    explicit FingerprintWidget(bool enabled, QWidget *parent = nullptr)
        : QWidget(parent), m_state(enabled ? State::Armed : State::Disabled) {
        setFixedSize(26, 22);
        m_pulseTimer.setInterval(45);
        connect(&m_pulseTimer, &QTimer::timeout, this, [this]() {
            m_phase += 0.12;
            update();
        });
        if (enabled) {
            m_pulseTimer.start();
        }
    }

    void setState(State s) {
        m_state = s;
        if (s == State::Armed) {
            if (!m_pulseTimer.isActive()) m_pulseTimer.start();
        } else {
            m_pulseTimer.stop();
        }
        update();
    }

protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);

        const QPalette pal = palette();
        QColor color = pal.color(QPalette::WindowText);
        qreal alpha = 0.85;

        if (m_state == State::Disabled) {
            alpha = 0.22;
        } else if (m_state == State::Armed) {
            alpha = 0.62 + 0.34 * (0.5 + 0.5 * std::sin(m_phase));
        } else if (m_state == State::Matched) {
            color = QColor(QStringLiteral("#22c55e"));
            alpha = 1.0;
        } else if (m_state == State::Error) {
            color = QColor(QStringLiteral("#ef4444"));
            alpha = 1.0;
        }

        color.setAlphaF(alpha);
        QPen pen(color, 1.7, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        p.setPen(pen);
        p.setBrush(Qt::NoBrush);

        // Scale 24x24 Lucide-style fingerprint arcs cleanly into widget rect
        const qreal side = qMin(width(), height()) - 2.0;
        p.translate((width() - side) / 2.0, (height() - side) / 2.0);
        p.scale(side / 24.0, side / 24.0);

        // Outer top arc
        QPainterPath p1;
        p1.arcMoveTo(2.0, 2.0, 20.0, 20.0, 32);
        p1.arcTo(2.0, 2.0, 20.0, 20.0, 32, 148);
        p.drawPath(p1);

        // Middle arc + right tail
        QPainterPath p2;
        p2.arcMoveTo(5.5, 5.5, 13.0, 13.0, 0);
        p2.arcTo(5.5, 5.5, 13.0, 13.0, 0, 195);
        p.drawPath(p2);

        QPainterPath p2r;
        p2r.moveTo(18.5, 12.0);
        p2r.quadTo(18.6, 16.8, 17.3, 21.0);
        p.drawPath(p2r);

        // Inner ridge
        QPainterPath p3;
        p3.arcMoveTo(9.0, 9.0, 6.0, 6.0, 0);
        p3.arcTo(9.0, 9.0, 6.0, 6.0, 0, 180);
        p3.quadTo(9.0, 17.2, 8.2, 21.2);
        p.drawPath(p3);

        // Center whorl + lower stem
        QPainterPath p4;
        p4.moveTo(12.0, 11.8);
        p4.quadTo(12.2, 16.8, 11.4, 21.6);
        p.drawPath(p4);

        QPainterPath p5;
        p5.moveTo(15.0, 12.0);
        p5.quadTo(15.1, 17.4, 14.2, 21.8);
        p.drawPath(p5);

        // Left outer lower stroke
        QPainterPath p6;
        p6.moveTo(5.5, 14.0);
        p6.quadTo(5.3, 17.0, 4.6, 19.2);
        p.drawPath(p6);

        // Right outer short arc
        QPainterPath p7;
        p7.moveTo(21.7, 10.6);
        p7.quadTo(22.0, 13.5, 21.5, 16.0);
        p.drawPath(p7);
    }

private:
    State m_state;
    qreal m_phase = 0.0;
    QTimer m_pulseTimer;
};

class PromptHud : public QWidget {
public:
    PromptHud(const QString &threadTitle,
              const QString &command,
              const QString &reason,
              bool hasFprint)
        : m_hasFprint(hasFprint) {
        setWindowFlags(Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint);
        setAttribute(Qt::WA_TranslucentBackground, true);
        setFixedWidth(520);

        const QPalette pal = QApplication::palette();
        const QColor bg = pal.color(QPalette::Window);
        const QColor base = pal.color(QPalette::Base);
        const QColor fg = pal.color(QPalette::WindowText);
        QColor muted = pal.color(QPalette::PlaceholderText);
        if (!muted.isValid() || muted == fg) {
            muted = fg;
            muted.setAlphaF(0.62);
        }
        QColor border = pal.color(QPalette::Mid);
        if (border == bg) {
            border = fg;
            border.setAlphaF(0.20);
        }

        // Subtle code surface slightly deeper/contrasted against window surface
        QColor codeBg = base;
        if (codeBg == bg) {
            codeBg = bg.lightness() < 128 ? bg.darker(125) : bg.lighter(108);
        }

        m_borderNormal = border.name(QColor::HexArgb);
        m_borderError = QStringLiteral("#ef4444");
        m_borderMatch = QStringLiteral("#22c55e");
        m_codeBgCss = codeBg.name(QColor::HexArgb);

        auto *outer = new QVBoxLayout(this);
        outer->setContentsMargins(0, 0, 0, 0);

        m_card = new QFrame(this);
        m_card->setObjectName(QStringLiteral("asudoCard"));
        m_card->setStyleSheet(QStringLiteral(
            "#asudoCard { background-color: %1; border: 1px solid %2; border-radius: 10px; }")
            .arg(bg.name(QColor::HexArgb), m_borderNormal));
        outer->addWidget(m_card);

        auto *layout = new QVBoxLayout(m_card);
        layout->setContentsMargins(13, 11, 13, 11);
        layout->setSpacing(8);

        // Row 1 (2A header): Thread Title · Reason
        auto *header = new QLabel(m_card);
        header->setWordWrap(true);
        header->setTextFormat(Qt::RichText);
        QString headerHtml = QStringLiteral("<span style=\"font-weight:600;color:%1;\">%2</span>")
                                 .arg(fg.name(QColor::HexRgb), escapeHtml(threadTitle));
        if (!reason.trimmed().isEmpty()) {
            QColor sepCol = muted;
            sepCol.setAlphaF(0.55);
            headerHtml += QStringLiteral(" <span style=\"color:%1;\">&middot;</span> <span style=\"color:%2;\">%3</span>")
                              .arg(sepCol.name(QColor::HexArgb), muted.name(QColor::HexArgb), escapeHtml(reason.trimmed()));
        }
        header->setText(headerHtml);
        QFont headFont = font();
        headFont.setPointSizeF(qMax(9.5, headFont.pointSizeF()));
        header->setFont(headFont);
        layout->addWidget(header);

        // Row 2: Visually distinct monospace Command block
        auto *cmdBox = new QLabel(m_card);
        cmdBox->setWordWrap(true);
        cmdBox->setTextFormat(Qt::RichText);
        cmdBox->setTextInteractionFlags(Qt::TextSelectableByMouse);
        QFont monoFont = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        monoFont.setPointSizeF(qMax(9.5, headFont.pointSizeF()));
        cmdBox->setFont(monoFont);
        cmdBox->setText(formatCommandHtml(command, fg, muted));
        cmdBox->setStyleSheet(QStringLiteral(
            "background-color: %1; border: 1px solid %2; border-radius: 7px; padding: 7px 10px;")
            .arg(m_codeBgCss, m_borderNormal));
        layout->addWidget(cmdBox);

        // Row 3 (2C unified auth box): Password input + vertical divider + fingerprint icon
        m_authBox = new QFrame(m_card);
        m_authBox->setObjectName(QStringLiteral("authBox"));
        m_authBox->setFixedHeight(34);
        applyAuthBoxStyle(m_borderNormal);

        auto *authLayout = new QHBoxLayout(m_authBox);
        authLayout->setContentsMargins(10, 0, 8, 0);
        authLayout->setSpacing(8);

        m_pwEdit = new QLineEdit(m_authBox);
        m_pwEdit->setEchoMode(QLineEdit::Password);
        m_pwEdit->setPlaceholderText(QStringLiteral("Password"));
        m_pwEdit->setFrame(false);
        m_pwEdit->setStyleSheet(QStringLiteral(
            "QLineEdit { background: transparent; border: none; color: %1; }")
            .arg(fg.name(QColor::HexRgb)));
        authLayout->addWidget(m_pwEdit, 1);

        auto *divider = new QFrame(m_authBox);
        divider->setFixedSize(1, 18);
        divider->setStyleSheet(QStringLiteral("background-color: %1;").arg(m_borderNormal));
        authLayout->addWidget(divider);

        m_fpWidget = new FingerprintWidget(hasFprint, m_authBox);
        authLayout->addWidget(m_fpWidget);

        layout->addWidget(m_authBox);

        connect(m_pwEdit, &QLineEdit::returnPressed, this, [this]() {
            if (m_done) return;
            const QString pw = m_pwEdit->text();
            if (pw.isEmpty()) return;
            m_pwEdit->setEnabled(false);
            QJsonObject msg;
            msg[QStringLiteral("type")] = QStringLiteral("password");
            msg[QStringLiteral("value")] = pw;
            emitJson(msg);
        });

        m_pwEdit->installEventFilter(this);
        adjustSize();
    }

    void focusPassword() {
        m_pwEdit->setFocus(Qt::ActiveWindowFocusReason);
    }

    void handleDaemonStatus(const QString &state) {
        if (state == QStringLiteral("matched")) {
            m_done = true;
            m_fpWidget->setState(FingerprintWidget::State::Matched);
            applyAuthBoxStyle(m_borderMatch);
            QTimer::singleShot(140, qApp, &QCoreApplication::quit);
        } else if (state == QStringLiteral("retry")) {
            m_fpWidget->setState(FingerprintWidget::State::Error);
            applyAuthBoxStyle(m_borderError);
            QTimer::singleShot(700, this, [this]() {
                if (!m_done) {
                    m_fpWidget->setState(m_hasFprint ? FingerprintWidget::State::Armed : FingerprintWidget::State::Disabled);
                    applyAuthBoxStyle(m_borderNormal);
                }
            });
        } else if (state == QStringLiteral("pw_failed")) {
            m_pwEdit->clear();
            m_pwEdit->setEnabled(true);
            m_pwEdit->setFocus();
            applyAuthBoxStyle(m_borderError);
            QTimer::singleShot(700, this, [this]() {
                if (!m_done) {
                    applyAuthBoxStyle(m_borderNormal);
                }
            });
        } else if (state == QStringLiteral("close")) {
            m_done = true;
            qApp->quit();
        }
    }

    void cancelAndQuit() {
        if (m_done) return;
        m_done = true;
        QJsonObject msg;
        msg[QStringLiteral("type")] = QStringLiteral("cancel");
        emitJson(msg);
        qApp->quit();
    }

protected:
    bool eventFilter(QObject *obj, QEvent *ev) override {
        if (obj == m_pwEdit && ev->type() == QEvent::KeyPress) {
            auto *ke = static_cast<QKeyEvent *>(ev);
            if (ke->key() == Qt::Key_Escape) {
                cancelAndQuit();
                return true;
            }
        }
        return QWidget::eventFilter(obj, ev);
    }

    void keyPressEvent(QKeyEvent *ev) override {
        if (ev->key() == Qt::Key_Escape) {
            cancelAndQuit();
            return;
        }
        QWidget::keyPressEvent(ev);
    }

    void closeEvent(QCloseEvent *ev) override {
        cancelAndQuit();
        QWidget::closeEvent(ev);
    }

private:
    void applyAuthBoxStyle(const QString &borderCss) {
        m_authBox->setStyleSheet(QStringLiteral(
            "#authBox { background-color: %1; border: 1px solid %2; border-radius: 7px; }")
            .arg(m_codeBgCss, borderCss));
    }

    bool m_hasFprint = true;
    bool m_done = false;
    QString m_borderNormal;
    QString m_borderError;
    QString m_borderMatch;
    QString m_codeBgCss;
    QFrame *m_card = nullptr;
    QFrame *m_authBox = nullptr;
    QLineEdit *m_pwEdit = nullptr;
    FingerprintWidget *m_fpWidget = nullptr;
};

} // namespace

int main(int argc, char **argv) {
    // Read single init JSON line from stdin before initializing Qt
    std::string initLine;
    if (!std::getline(std::cin, initLine)) {
        return 1;
    }
    const QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(initLine));
    if (!doc.isObject()) {
        return 1;
    }
    const QJsonObject init = doc.object();
    const QString threadTitle = init.value(QStringLiteral("thread")).toString(QStringLiteral("asudo"));
    const QString command = init.value(QStringLiteral("command")).toString();
    const QString reason = init.value(QStringLiteral("reason")).toString();
    const bool hasFprint = init.value(QStringLiteral("fprint")).toBool(true);

    QApplication app(argc, argv);

    PromptHud hud(threadTitle, command, reason, hasFprint);

    // Configure Wayland layer-shell anchored top-center on active output
    hud.winId();
    if (QWindow *wh = hud.windowHandle()) {
        if (auto *ls = LayerShellQt::Window::get(wh)) {
            ls->setLayer(LayerShellQt::Window::LayerOverlay);
            ls->setAnchors(LayerShellQt::Window::AnchorTop);
            ls->setMargins(QMargins(0, 14, 0, 0));
            ls->setKeyboardInteractivity(LayerShellQt::Window::KeyboardInteractivityExclusive);
            ls->setWantsToBeOnActiveScreen(true);
            ls->setScope(QStringLiteral("asudo-prompt"));
            ls->setCloseOnDismissed(true);
        }
    }

    // Watch stdin asynchronously for daemon status updates (matched / retry / pw_failed / close)
    int flags = ::fcntl(STDIN_FILENO, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK);
    }
    QByteArray stdinBuf;
    auto *notifier = new QSocketNotifier(STDIN_FILENO, QSocketNotifier::Read, &hud);
    QObject::connect(notifier, &QSocketNotifier::activated, &hud, [&hud, &stdinBuf, notifier]() {
        char buf[1024];
        for (;;) {
            ssize_t n = ::read(STDIN_FILENO, buf, sizeof(buf));
            if (n > 0) {
                stdinBuf.append(buf, static_cast<int>(n));
            } else if (n == 0) {
                notifier->setEnabled(false);
                qApp->quit();
                return;
            } else {
                break;
            }
        }
        int nl;
        while ((nl = stdinBuf.indexOf('\n')) >= 0) {
            QByteArray line = stdinBuf.left(nl);
            stdinBuf.remove(0, nl + 1);
            const QJsonDocument d = QJsonDocument::fromJson(line);
            if (d.isObject()) {
                const QJsonObject o = d.object();
                if (o.value(QStringLiteral("type")).toString() == QStringLiteral("status")) {
                    hud.handleDaemonStatus(o.value(QStringLiteral("state")).toString());
                }
            }
        }
    });

    hud.show();
    hud.focusPassword();
    return app.exec();
}
