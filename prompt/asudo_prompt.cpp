// asudo-prompt: Native Wayland top-center authentication HUD (Qt6 + LayerShellQt)
//
// Communicates with asudo-daemon over private stdin/stdout NDJSON:
//   stdin  -> {"type":"init","thread":"...","command":"...","cwd":"...","reason":"...","grant":"...",
//              "fprint":true,"stdin":{...}}
//   stdin  -> {"type":"status","state":"arming"|"ready"|"reading"|"retry"|"pw_failed"|"unavailable"|"matched"|"close","hint":"..."}
//   stdout <- {"type":"shown"}            (once the HUD surface is mapped; gates fingerprint arming)
//   stdout <- {"type":"password","value":"..."}
//   stdout <- {"type":"cancel"}
//
// Exits non-zero without showing anything if the compositor lacks zwlr_layer_shell_v1,
// so asudo-daemon falls back to Polkit instead of showing a non-grabbing window.

#include <LayerShellQt/Window>

#include <QAbstractTextDocumentLayout>
#include <QApplication>
#include <QClipboard>
#include <QColor>
#include <QEvent>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QFrame>
#include <QHBoxLayout>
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
#include <QSocketNotifier>
#include <QTextDocument>
#include <QTextEdit>
#include <QTextOption>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>
#include <QWindow>

#include <wayland-client.h>

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

namespace {

void scrub(QByteArray &buf) {
    if (!buf.isEmpty()) explicit_bzero(buf.data(), static_cast<size_t>(buf.size()));
}

void scrub(QString &str) {
    if (!str.isEmpty()) explicit_bzero(str.data(), static_cast<size_t>(str.size()) * sizeof(QChar));
}

void writeAll(const QByteArray &line) {
    const char *p = line.constData();
    size_t left = static_cast<size_t>(line.size());
    while (left > 0) {
        const ssize_t n = ::write(STDOUT_FILENO, p, left);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;
        }
        p += n;
        left -= static_cast<size_t>(n);
    }
}

void emitJson(const QJsonObject &obj) {
    QByteArray line = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    line.append('\n');
    writeAll(line);
    scrub(line);
}

// Builds the password line by hand so no copy of the secret lands in QJsonObject storage we cannot scrub.
void emitPassword(QString &pw) {
    QByteArray utf8 = pw.toUtf8();
    static constexpr char kPrefix[] = "{\"type\":\"password\",\"value\":\"";
    static constexpr char kSuffix[] = "\"}\n";
    static constexpr char kHex[] = "0123456789abcdef";
    QByteArray line;
    // Worst case every byte becomes \u00XX; reserving up front avoids reallocations leaving stray copies.
    line.reserve(static_cast<qsizetype>(sizeof(kPrefix) + sizeof(kSuffix)) + utf8.size() * 6);
    line.append(kPrefix);
    for (const char ch : std::as_const(utf8)) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == '"' || c == '\\') {
            line.append('\\');
            line.append(static_cast<char>(c));
        } else if (c < 0x20) {
            line.append("\\u00");
            line.append(kHex[c >> 4]);
            line.append(kHex[c & 0xf]);
        } else {
            line.append(static_cast<char>(c));
        }
    }
    line.append(kSuffix);
    writeAll(line);
    scrub(line);
    scrub(utf8);
    scrub(pw);
}

constexpr int kExitNoLayerShell = 3;

// Probe a connected wl_display's globals for wlr-layer-shell support.
bool probeDisplayForLayerShell(wl_display *display) {
    if (!display) return false;
    bool found = false;
    static const wl_registry_listener listener = {
        [](void *data, wl_registry *, uint32_t, const char *iface, uint32_t) {
            if (std::strcmp(iface, "zwlr_layer_shell_v1") == 0) *static_cast<bool *>(data) = true;
        },
        [](void *, wl_registry *, uint32_t) {},
    };
    wl_registry *registry = wl_display_get_registry(display);
    wl_registry_add_listener(registry, &listener, &found);
    const bool ok = wl_display_roundtrip(display) >= 0;
    wl_registry_destroy(registry);
    return ok && found;
}

// Probe the compositor's globals on a private connection for wlr-layer-shell support.
bool compositorHasLayerShell() {
    wl_display *display = wl_display_connect(nullptr);
    if (!display) return false;
    const bool found = probeDisplayForLayerShell(display);
    wl_display_disconnect(display);
    return found;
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

QString formatBytes(qint64 bytes) {
    if (bytes >= 1024) {
        return QStringLiteral("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    }
    return QStringLiteral("%1 B").arg(bytes);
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
    // pre-wrap keeps runs of spaces (quoted args, paths) exactly as they execute while
    // still letting the view wrap long lines.
    return QStringLiteral("<div style=\"white-space:pre-wrap;\">%1</div>").arg(out);
}

// Read-only text box that wraps anywhere (long tokens, payloads and paths are never clipped),
// grows with its content up to maxLines visual (laid-out) lines and then scrolls, so no part
// of the text can be hidden. Whenever the laid-out text is taller than the box, an always-visible
// cue in a strip reserved below the text says there is more to scroll to.
class WrapView : public QTextEdit {
public:
    WrapView(const QFont &textFont, int maxLines, int margin, QWidget *parent = nullptr)
        : QTextEdit(parent) {
        setReadOnly(true);
        setFrameStyle(QFrame::NoFrame);
        setFont(textFont);
        setFocusPolicy(Qt::NoFocus);
        setTextInteractionFlags(Qt::TextSelectableByMouse);
        setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        setLineWrapMode(QTextEdit::WidgetWidth);
        setWordWrapMode(QTextOption::WrapAtWordBoundaryOrAnywhere);
        document()->setDocumentMargin(margin);
        QSizePolicy sp(QSizePolicy::Expanding, QSizePolicy::Preferred);
        sp.setHeightForWidth(true);
        setSizePolicy(sp);
        m_maxContentHeight = maxLines * QFontMetrics(textFont).lineSpacing() + 2 * margin;

        m_cue = new QLabel(QStringLiteral("\u25bc More below \u2014 scroll to see all"), this);
        QFont cueFont = font();
        cueFont.setPointSizeF(qMax(7.5, textFont.pointSizeF() - 1.5));
        cueFont.setWeight(QFont::DemiBold);
        m_cue->setFont(cueFont);
        m_cue->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
        m_cue->setStyleSheet(QStringLiteral("QLabel { background: transparent; color: #f59e0b; padding-right: 4px; }"));
        m_cue->hide();
        m_cueHeight = QFontMetrics(cueFont).height() + 2;
        connect(document()->documentLayout(), &QAbstractTextDocumentLayout::documentSizeChanged,
                this, [this]() { updateOverflowCue(); });
    }

    bool hasHeightForWidth() const override { return true; }

    int heightForWidth(int w) const override {
        const int frame = 2 * frameWidth();
        std::unique_ptr<QTextDocument> doc(document()->clone());
        doc->setDefaultFont(font());
        doc->setDefaultTextOption(document()->defaultTextOption());
        doc->setDocumentMargin(document()->documentMargin());
        doc->setTextWidth(qMax(1, w - frame));
        const int contentH = static_cast<int>(std::ceil(doc->size().height()));
        // Overflowing text keeps its full maxLines of view; the cue gets its own strip.
        if (contentH > m_maxContentHeight) return m_maxContentHeight + m_cueHeight + frame;
        return contentH + frame;
    }

    QSize sizeHint() const override {
        const int w = QTextEdit::sizeHint().width();
        return QSize(w, heightForWidth(w));
    }

    QSize minimumSizeHint() const override {
        return QSize(40, QFontMetrics(font()).lineSpacing() + 2 * frameWidth());
    }

protected:
    void resizeEvent(QResizeEvent *ev) override {
        QTextEdit::resizeEvent(ev);
        updateOverflowCue();
    }

private:
    void updateOverflowCue() {
        // Compare against the room the text has without the cue strip, so showing the cue
        // (which only shrinks the viewport) can never flip the result back.
        const int avail = height() - 2 * frameWidth();
        const bool over = static_cast<int>(std::ceil(document()->size().height())) > avail;
        if (over != m_overflowing) {
            m_overflowing = over;
            setViewportMargins(0, 0, 0, over ? m_cueHeight : 0);
            m_cue->setVisible(over);
        }
        if (over) {
            const QRect vp = viewport()->geometry();
            m_cue->setGeometry(vp.left(), vp.bottom() + 1, vp.width(), m_cueHeight);
            m_cue->raise();
        }
    }

    int m_maxContentHeight = 0;
    int m_cueHeight = 0;
    bool m_overflowing = false;
    QLabel *m_cue = nullptr;
};

// The marker sanitize_display() appends when it cuts display text off at its cap.
int truncatedChars(const QString &text) {
    static const QRegularExpression re(QStringLiteral(" \u2026\\[\\+(\\d+) chars truncated\\]$"));
    const QRegularExpressionMatch m = re.match(text);
    return m.hasMatch() ? m.captured(1).toInt() : 0;
}

// A notice kept outside any scroll area, so it can never sit below the fold.
QLabel *makeNoticeLabel(const QString &text, const QFont &baseFont, QWidget *parent) {
    auto *lbl = new QLabel(text, parent);
    lbl->setWordWrap(true);
    QFont f = baseFont;
    f.setWeight(QFont::DemiBold);
    lbl->setFont(f);
    lbl->setStyleSheet(QStringLiteral("color: #f59e0b;"));
    return lbl;
}

QString scrollBarCss(const QColor &muted) {
    QColor handle = muted;
    handle.setAlphaF(0.55);
    return QStringLiteral(
        "QScrollBar:vertical { width: 6px; background: transparent; margin: 3px 2px 3px 0; }"
        "QScrollBar::handle:vertical { background: %1; border-radius: 2px; min-height: 16px; }"
        "QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }"
        "QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }")
        .arg(handle.name(QColor::HexArgb));
}

class FingerprintWidget : public QWidget {
public:
    enum class State { Arming, Ready, Reading, Error, Unavailable };

    explicit FingerprintWidget(bool enabled, QWidget *parent = nullptr)
        : QWidget(parent), m_state(enabled ? State::Arming : State::Unavailable) {
        setFixedSize(28, 24);
        m_animTimer.setInterval(33); // ~30 fps smooth animation
        connect(&m_animTimer, &QTimer::timeout, this, [this]() {
            m_phase += 0.085;
            update();
        });
        if (enabled) {
            m_animTimer.start();
        }
    }

    void setState(State s) {
        m_state = s;
        if (s == State::Arming || s == State::Ready || s == State::Reading) {
            if (!m_animTimer.isActive()) m_animTimer.start();
        } else {
            m_animTimer.stop();
        }
        update();
    }

    State state() const { return m_state; }

protected:
    void paintEvent(QPaintEvent *) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);

        const QPalette pal = palette();
        const QColor fg = pal.color(QPalette::WindowText);
        const QColor accent = pal.color(QPalette::Highlight).isValid()
                                  ? pal.color(QPalette::Highlight)
                                  : fg;
        const QRectF bounds(1.5, 1.5, width() - 3.0, height() - 3.0);
        const QPointF center = bounds.center();

        // 1. Live background / perimeter status indicator
        if (m_state == State::Arming) {
            // Subtle rotating arc while sensor wakes up (~180ms)
            QColor arcCol = fg;
            arcCol.setAlphaF(0.45);
            QPen arcPen(arcCol, 1.4, Qt::SolidLine, Qt::RoundCap);
            p.setPen(arcPen);
            p.setBrush(Qt::NoBrush);
            const qreal r = qMin(bounds.width(), bounds.height()) / 2.0 - 0.5;
            const QRectF ringRect(center.x() - r, center.y() - r, r * 2.0, r * 2.0);
            const int startDeg = static_cast<int>(std::fmod(m_phase * 140.0, 360.0));
            p.drawArc(ringRect, -startDeg * 16, -95 * 16);
        } else if (m_state == State::Ready) {
            // Clearly visible breathing halo + subtle expanding ring so you know it's armed
            const qreal cycle = std::fmod(m_phase * 0.35, 1.0); // 0..1 repeating ~1.9s
            const qreal maxR = qMin(bounds.width(), bounds.height()) / 2.0;

            QColor glow = fg;
            glow.setAlphaF(0.06 + 0.08 * (0.5 + 0.5 * std::sin(m_phase * 1.4)));
            p.setPen(Qt::NoPen);
            p.setBrush(glow);
            p.drawEllipse(center, maxR - 1.0, maxR - 1.0);

            const qreal ringR = 5.0 + cycle * (maxR - 5.2);
            QColor ringCol = fg;
            ringCol.setAlphaF((1.0 - cycle) * 0.42);
            p.setPen(QPen(ringCol, 1.1));
            p.setBrush(Qt::NoBrush);
            p.drawEllipse(center, ringR, ringR);
        } else if (m_state == State::Reading) {
            // Bright active ring + vertical scan sweep while finger is present
            const qreal maxR = qMin(bounds.width(), bounds.height()) / 2.0 - 0.5;
            QColor ringCol = accent;
            ringCol.setAlphaF(0.75);
            p.setPen(QPen(ringCol, 1.5));
            QColor fill = accent;
            fill.setAlphaF(0.14);
            p.setBrush(fill);
            p.drawEllipse(center, maxR, maxR);
        } else if (m_state == State::Error) {
            const qreal maxR = qMin(bounds.width(), bounds.height()) / 2.0 - 0.5;
            QColor errFill(QStringLiteral("#ef4444"));
            errFill.setAlphaF(0.18);
            p.setPen(Qt::NoPen);
            p.setBrush(errFill);
            p.drawEllipse(center, maxR, maxR);
        }

        // 2. Fingerprint ridge glyph
        QColor glyphCol = fg;
        qreal glyphAlpha = 0.92;
        if (m_state == State::Arming) {
            glyphAlpha = 0.38;
        } else if (m_state == State::Ready) {
            glyphAlpha = 0.78 + 0.22 * (0.5 + 0.5 * std::sin(m_phase * 1.4));
        } else if (m_state == State::Reading) {
            glyphCol = accent;
            glyphAlpha = 1.0;
        } else if (m_state == State::Error) {
            glyphCol = QColor(QStringLiteral("#ef4444"));
            glyphAlpha = 1.0;
        } else if (m_state == State::Unavailable) {
            glyphAlpha = 0.24;
        }

        glyphCol.setAlphaF(glyphAlpha);
        p.save();
        QPen pen(glyphCol, 1.65, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
        p.setPen(pen);
        p.setBrush(Qt::NoBrush);

        const qreal side = qMin(width(), height()) - 6.0;
        p.translate((width() - side) / 2.0, (height() - side) / 2.0);
        p.scale(side / 24.0, side / 24.0);

        QPainterPath p1;
        p1.arcMoveTo(2.0, 2.0, 20.0, 20.0, 32);
        p1.arcTo(2.0, 2.0, 20.0, 20.0, 32, 148);
        p.drawPath(p1);

        QPainterPath p2;
        p2.arcMoveTo(5.5, 5.5, 13.0, 13.0, 0);
        p2.arcTo(5.5, 5.5, 13.0, 13.0, 0, 195);
        p.drawPath(p2);

        QPainterPath p2r;
        p2r.moveTo(18.5, 12.0);
        p2r.quadTo(18.6, 16.8, 17.3, 21.0);
        p.drawPath(p2r);

        QPainterPath p3;
        p3.arcMoveTo(9.0, 9.0, 6.0, 6.0, 0);
        p3.arcTo(9.0, 9.0, 6.0, 6.0, 0, 180);
        p3.quadTo(9.0, 17.2, 8.2, 21.2);
        p.drawPath(p3);

        QPainterPath p4;
        p4.moveTo(12.0, 11.8);
        p4.quadTo(12.2, 16.8, 11.4, 21.6);
        p.drawPath(p4);

        QPainterPath p5;
        p5.moveTo(15.0, 12.0);
        p5.quadTo(15.1, 17.4, 14.2, 21.8);
        p.drawPath(p5);

        QPainterPath p6;
        p6.moveTo(5.5, 14.0);
        p6.quadTo(5.3, 17.0, 4.6, 19.2);
        p.drawPath(p6);

        QPainterPath p7;
        p7.moveTo(21.7, 10.6);
        p7.quadTo(22.0, 13.5, 21.5, 16.0);
        p.drawPath(p7);

        // Diagonal slash when unavailable
        if (m_state == State::Unavailable) {
            QColor slash = fg;
            slash.setAlphaF(0.42);
            p.setPen(QPen(slash, 1.8, Qt::SolidLine, Qt::RoundCap));
            p.drawLine(QPointF(3.5, 20.5), QPointF(20.5, 3.5));
        }

        // Fast horizontal scan-bar sweep while actively reading
        if (m_state == State::Reading) {
            const qreal y = 3.0 + 18.0 * (0.5 + 0.5 * std::sin(m_phase * 5.0));
            QColor bar = fg;
            bar.setAlphaF(0.95);
            p.setPen(QPen(bar, 1.6, Qt::SolidLine, Qt::RoundCap));
            p.drawLine(QPointF(2.5, y), QPointF(21.5, y));
        }
        p.restore();
    }

private:
    State m_state;
    qreal m_phase = 0.0;
    QTimer m_animTimer;
};

// Password field that keeps the secret in its own fixed buffer and scrubs it. The
// QLineEdit underneath only ever holds filler characters, so its text, undo history
// and editing buffers never contain a copy of the password. The buffer holds whole
// code points, one per filler character, so cursor and selection positions in the
// control index it directly and edits never split a surrogate pair.
class SecureLineEdit : public QLineEdit {
public:
    static constexpr int kMaxLen = 512;

    explicit SecureLineEdit(QWidget *parent) : QLineEdit(parent) {
        setEchoMode(QLineEdit::Password);
        setContextMenuPolicy(Qt::NoContextMenu);
        setAcceptDrops(false);
        setAttribute(Qt::WA_InputMethodEnabled, false);
        // A user edit that reached the control bypassed the secret buffer: drop everything.
        connect(this, &QLineEdit::textEdited, this, [this]() { wipe(); });
    }

    ~SecureLineEdit() override { explicit_bzero(m_buf, sizeof(m_buf)); }

    bool hasSecret() const { return m_len > 0; }

    // Returns the secret and wipes the field. The caller must scrub the returned copy.
    QString takeSecret() {
        QString secret;
        secret.reserve(m_len * 2);  // appends below never reallocate and leave a stale copy
        for (int i = 0; i < m_len; ++i) {
            const char32_t cp = m_buf[i];
            if (QChar::requiresSurrogates(cp)) {
                secret.append(QChar(QChar::highSurrogate(cp)));
                secret.append(QChar(QChar::lowSurrogate(cp)));
            } else {
                secret.append(QChar(static_cast<char16_t>(cp)));
            }
        }
        wipe();
        return secret;
    }

    void wipe() {
        explicit_bzero(m_buf, sizeof(m_buf));
        m_len = 0;
        QLineEdit::setText(QString());
    }

protected:
    void keyPressEvent(QKeyEvent *ev) override {
        if (ev->key() == Qt::Key_Return || ev->key() == Qt::Key_Enter || isNavigation(ev)) {
            QLineEdit::keyPressEvent(ev);
            return;
        }
        ev->accept();
        int start = cursorPosition();
        int end = start;
        if (hasSelectedText()) {
            start = selectionStart();
            end = selectionEnd();
        }
        if (ev->matches(QKeySequence::DeleteStartOfWord)) {
            replaceRange(0, end, {});
        } else if (ev->matches(QKeySequence::DeleteEndOfWord) || ev->matches(QKeySequence::DeleteEndOfLine)) {
            replaceRange(start, m_len, {});
        } else if (ev->matches(QKeySequence::DeleteCompleteLine)) {
            replaceRange(0, m_len, {});
        } else if (ev->matches(QKeySequence::Paste)) {
            QString pasted = QGuiApplication::clipboard()->text();
            replaceRange(start, end, pasted);
            scrub(pasted);
        } else if (ev->key() == Qt::Key_Backspace) {
            replaceRange(start == end ? start - 1 : start, end, {});
        } else if (ev->key() == Qt::Key_Delete) {
            replaceRange(start, start == end ? end + 1 : end, {});
        } else {
            QString typed = ev->text();
            const bool ctrl = ev->modifiers() & (Qt::ControlModifier | Qt::MetaModifier);
            const bool altGr = ev->modifiers() & Qt::AltModifier;
            if (!typed.isEmpty() && QChar::isPrint(codePointAt(typed, 0)) && (!ctrl || altGr)) {
                replaceRange(start, end, typed);
            }
            scrub(typed);
        }
    }

    void inputMethodEvent(QInputMethodEvent *ev) override {
        QString commit = ev->commitString();
        if (!commit.isEmpty()) {
            const int pos = hasSelectedText() ? selectionStart() : cursorPosition();
            replaceRange(pos, hasSelectedText() ? selectionEnd() : pos, commit);
        }
        scrub(commit);
        ev->accept();
    }

    void mouseReleaseEvent(QMouseEvent *ev) override {
        // Middle-click pastes the primary selection straight into the control.
        if (ev->button() == Qt::MiddleButton) {
            ev->accept();
            return;
        }
        QLineEdit::mouseReleaseEvent(ev);
    }

private:
    static bool isNavigation(QKeyEvent *ev) {
        static constexpr QKeySequence::StandardKey kKeys[] = {
            QKeySequence::MoveToNextChar,      QKeySequence::MoveToPreviousChar,
            QKeySequence::MoveToNextWord,      QKeySequence::MoveToPreviousWord,
            QKeySequence::MoveToStartOfLine,   QKeySequence::MoveToEndOfLine,
            QKeySequence::MoveToStartOfBlock,  QKeySequence::MoveToEndOfBlock,
            QKeySequence::MoveToStartOfDocument, QKeySequence::MoveToEndOfDocument,
            QKeySequence::SelectNextChar,      QKeySequence::SelectPreviousChar,
            QKeySequence::SelectNextWord,      QKeySequence::SelectPreviousWord,
            QKeySequence::SelectStartOfLine,   QKeySequence::SelectEndOfLine,
            QKeySequence::SelectStartOfBlock,  QKeySequence::SelectEndOfBlock,
            QKeySequence::SelectStartOfDocument, QKeySequence::SelectEndOfDocument,
            QKeySequence::SelectAll,
        };
        return std::any_of(std::begin(kKeys), std::end(kKeys), [ev](auto k) { return ev->matches(k); });
    }

    // The code point starting at UTF-16 index i of str; a lone surrogate maps to itself.
    static char32_t codePointAt(const QString &str, qsizetype i) {
        const QChar c = str.at(i);
        if (c.isHighSurrogate() && i + 1 < str.size() && str.at(i + 1).isLowSurrogate()) {
            return QChar::surrogateToUcs4(c, str.at(i + 1));
        }
        return c.unicode();
    }

    // Replaces code points m_buf[start, end) with the code points of ins, in place,
    // zeroing any vacated tail. Unpaired surrogates in ins are dropped.
    void replaceRange(int start, int end, const QString &ins) {
        start = std::clamp(start, 0, m_len);
        end = std::clamp(end, start, m_len);
        const int tail = m_len - end;
        const int room = kMaxLen - start - tail;
        // Count the code points to insert first, so they can be decoded straight into
        // m_buf without a temporary copy.
        int n = 0;
        for (qsizetype i = 0; i < ins.size() && n < room; ++i) {
            const char32_t cp = codePointAt(ins, i);
            if (QChar::requiresSurrogates(cp)) ++i;
            else if (QChar::isSurrogate(cp)) continue;
            ++n;
        }
        std::memmove(m_buf + start + n, m_buf + end, static_cast<size_t>(tail) * sizeof(char32_t));
        int pos = start;
        for (qsizetype i = 0; i < ins.size() && pos < start + n; ++i) {
            const char32_t cp = codePointAt(ins, i);
            if (QChar::requiresSurrogates(cp)) ++i;
            else if (QChar::isSurrogate(cp)) continue;
            m_buf[pos++] = cp;
        }
        const int newLen = start + n + tail;
        if (newLen < m_len) explicit_bzero(m_buf + newLen, static_cast<size_t>(m_len - newLen) * sizeof(char32_t));
        m_len = newLen;
        // setText also resets the control's undo history.
        QLineEdit::setText(QString(m_len, QLatin1Char('*')));
        setCursorPosition(start + n);
    }

    char32_t m_buf[kMaxLen] = {};
    int m_len = 0;
};

class PromptHud : public QWidget {
public:
    PromptHud(const QString &threadTitle,
              const QString &command,
              const QString &cwd,
              const QString &reason,
              const QString &grant,
              bool hasFprint,
              const QJsonObject &stdinInfo)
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

        QColor codeBg = base;
        if (codeBg == bg) {
            codeBg = bg.lightness() < 128 ? bg.darker(125) : bg.lighter(108);
        }
        QColor stdinBg = codeBg.lightness() < 128 ? codeBg.darker(115) : codeBg.lighter(104);

        m_borderNormal = border.name(QColor::HexArgb);
        m_borderError = QStringLiteral("#ef4444");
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

        // Row 2: Visually distinct monospace Command block (+ optional scrollable stdin preview)
        QFont monoFont = QFontDatabase::systemFont(QFontDatabase::FixedFont);
        monoFont.setPointSizeF(qMax(9.5, headFont.pointSizeF()));
        QFont noticeFont = font();
        noticeFont.setPointSizeF(qMax(8.0, headFont.pointSizeF() - 1.0));

        const bool hasStdin = !stdinInfo.isEmpty();
        constexpr int kCommandMaxLines = 8;
        if (!hasStdin) {
            auto *cmdBox = new WrapView(monoFont, kCommandMaxLines, 7, m_card);
            cmdBox->setHtml(formatCommandHtml(command, fg, muted));
            cmdBox->setStyleSheet(QStringLiteral(
                "QTextEdit { background-color: %1; border: 1px solid %2; border-radius: 7px; }")
                .arg(m_codeBgCss, m_borderNormal) + scrollBarCss(muted));
            layout->addWidget(cmdBox);
        } else {
            auto *cmdWrap = new QFrame(m_card);
            cmdWrap->setObjectName(QStringLiteral("cmdWrap"));
            cmdWrap->setStyleSheet(QStringLiteral(
                "#cmdWrap { background-color: %1; border: 1px solid %2; border-radius: 7px; }")
                .arg(m_codeBgCss, m_borderNormal));
            auto *cmdWrapLayout = new QVBoxLayout(cmdWrap);
            cmdWrapLayout->setContentsMargins(0, 0, 0, 0);
            cmdWrapLayout->setSpacing(0);

            auto *topRow = new QWidget(cmdWrap);
            auto *topRowLayout = new QHBoxLayout(topRow);
            topRowLayout->setSpacing(10);

            topRowLayout->setContentsMargins(3, 0, 10, 0);
            auto *cmdLbl = new WrapView(monoFont, kCommandMaxLines, 7, topRow);
            cmdLbl->setHtml(formatCommandHtml(command, fg, muted));
            cmdLbl->setStyleSheet(QStringLiteral("QTextEdit { background: transparent; border: none; }")
                                  + scrollBarCss(muted));
            topRowLayout->addWidget(cmdLbl, 1);

            QString badgeText;
            const QString stdinText = stdinInfo.value(QStringLiteral("text")).toString();
            const int stdinLines = stdinInfo.value(QStringLiteral("lines")).toInt(0);
            const bool stdinBinary = stdinInfo.value(QStringLiteral("binary")).toBool(false);
            const bool stdinStreaming = stdinInfo.value(QStringLiteral("streaming")).toBool(false);
            const bool stdinTruncated = stdinInfo.value(QStringLiteral("truncated")).toBool(false);

            const QString stdinKind = stdinStreaming ? QStringLiteral("live stdin") : QStringLiteral("stdin");
            if (!stdinText.isEmpty()) {
                badgeText = QStringLiteral("%1%2 %3 \u00b7 %4")
                                .arg(stdinLines)
                                .arg(stdinTruncated || stdinStreaming ? QStringLiteral("+") : QString())
                                .arg(stdinLines == 1 ? QStringLiteral("line") : QStringLiteral("lines"))
                                .arg(stdinKind);
            } else if (stdinBinary) {
                const qint64 bytes = stdinInfo.value(QStringLiteral("bytes")).toInteger(0);
                badgeText = QStringLiteral("%1%2 \u00b7 binary %3")
                                .arg(formatBytes(bytes))
                                .arg(stdinTruncated || stdinStreaming ? QStringLiteral("+") : QString())
                                .arg(stdinKind);
            } else {
                badgeText = stdinKind;
            }

            if (!badgeText.isEmpty()) {
                auto *badge = new QLabel(badgeText, topRow);
                QFont badgeFont = font();
                badgeFont.setPointSizeF(qMax(8.0, headFont.pointSizeF() - 1.5));
                badge->setFont(badgeFont);
                badge->setStyleSheet(QStringLiteral("color: %1;").arg(muted.name(QColor::HexArgb)));
                topRowLayout->addWidget(badge, 0, Qt::AlignRight | Qt::AlignVCenter);
            }

            cmdWrapLayout->addWidget(topRow);

            if (!stdinText.isEmpty()) {
                auto *sep = new QFrame(cmdWrap);
                sep->setFixedHeight(1);
                sep->setStyleSheet(QStringLiteral("background-color: %1;").arg(m_borderNormal));
                cmdWrapLayout->addWidget(sep);

                auto *previewBox = new QWidget(cmdWrap);
                previewBox->setObjectName(QStringLiteral("stdinPreview"));
                previewBox->setStyleSheet(QStringLiteral(
                    "#stdinPreview { background-color: %1; border-bottom-left-radius: 6px; border-bottom-right-radius: 6px; }")
                    .arg(stdinBg.name(QColor::HexArgb)));
                auto *previewLayout = new QVBoxLayout(previewBox);
                previewLayout->setContentsMargins(10, 6, 6, 6);
                previewLayout->setSpacing(3);

                QFont previewFont = monoFont;
                previewFont.setPointSizeF(qMax(8.5, monoFont.pointSizeF() - 1.0));
                // Sized by laid-out (wrapped) height, at most 5 visual lines; the rest scrolls
                // behind WrapView's overflow cue.
                auto *editor = new WrapView(previewFont, 5, 0, previewBox);
                editor->setPlainText(stdinText);

                QColor previewFg = fg;
                previewFg.setAlphaF(0.82);
                editor->setStyleSheet(QStringLiteral(
                    "QTextEdit { background: transparent; border: none; color: %1; }")
                    .arg(previewFg.name(QColor::HexArgb)) + scrollBarCss(muted));
                previewLayout->addWidget(editor);

                cmdWrapLayout->addWidget(previewBox);
            }

            // "truncated" means the 16,384-char preview cap cut stdin off: those chars are
            // not shown anywhere. A live stream additionally gets its own warning below.
            if (stdinTruncated) {
                auto *truncLbl = makeNoticeLabel(
                    QStringLiteral("\u26a0 Stdin preview truncated at 16,384 chars \u2014 remaining stdin is not shown"),
                    noticeFont, cmdWrap);
                truncLbl->setContentsMargins(10, 5, 10, 6);
                cmdWrapLayout->addWidget(truncLbl);
            }

            if (stdinStreaming) {
                auto *liveSep = new QFrame(cmdWrap);
                liveSep->setFixedHeight(1);
                liveSep->setStyleSheet(QStringLiteral("background-color: %1;").arg(m_borderNormal));
                cmdWrapLayout->addWidget(liveSep);

                auto *liveLbl = new QLabel(
                    QStringLiteral("\u26a0 Live stream \u2014 more stdin arrives after approval and is not shown here"),
                    cmdWrap);
                liveLbl->setWordWrap(true);
                QFont liveFont = font();
                liveFont.setPointSizeF(qMax(8.0, headFont.pointSizeF() - 1.0));
                liveFont.setWeight(QFont::DemiBold);
                liveLbl->setFont(liveFont);
                liveLbl->setContentsMargins(10, 5, 10, 6);
                liveLbl->setStyleSheet(QStringLiteral("color: #f59e0b;"));
                cmdWrapLayout->addWidget(liveLbl);
            }

            layout->addWidget(cmdWrap);
        }
        if (const int cut = truncatedChars(command); cut > 0) {
            layout->addWidget(makeNoticeLabel(
                QStringLiteral("\u26a0 Command too long to display \u2014 its last %1 chars are not shown").arg(cut),
                noticeFont, m_card));
        }

        // Row 2b: effective working directory (always shown) and what approval grants.
        QFont metaFont = font();
        metaFont.setPointSizeF(qMax(8.0, headFont.pointSizeF() - 1.5));
        {
            auto *cwdRow = new QWidget(m_card);
            auto *cwdLayout = new QHBoxLayout(cwdRow);
            cwdLayout->setContentsMargins(0, 0, 0, 0);
            cwdLayout->setSpacing(6);

            auto *cwdTag = new QLabel(QStringLiteral("in"), cwdRow);
            cwdTag->setFont(metaFont);
            cwdTag->setStyleSheet(QStringLiteral("color: %1;").arg(muted.name(QColor::HexArgb)));
            cwdLayout->addWidget(cwdTag, 0, Qt::AlignTop);

            QFont cwdFont = monoFont;
            cwdFont.setPointSizeF(qMax(8.0, monoFont.pointSizeF() - 1.0));
            auto *cwdView = new WrapView(cwdFont, 3, 0, cwdRow);
            cwdView->setPlainText(cwd.isEmpty() ? QStringLiteral("(unknown)") : cwd);
            QColor cwdFg = fg;
            cwdFg.setAlphaF(0.85);
            cwdView->setStyleSheet(QStringLiteral("QTextEdit { background: transparent; border: none; color: %1; }")
                                       .arg(cwdFg.name(QColor::HexArgb)) + scrollBarCss(muted));
            cwdLayout->addWidget(cwdView, 1);
            layout->addWidget(cwdRow);
            if (const int cut = truncatedChars(cwd); cut > 0) {
                layout->addWidget(makeNoticeLabel(
                    QStringLiteral("\u26a0 Directory too long to display \u2014 its last %1 chars are not shown").arg(cut),
                    noticeFont, m_card));
            }
        }
        if (!grant.trimmed().isEmpty()) {
            const bool grantsLease = grant.startsWith(QStringLiteral("Grants"));
            QColor grantCol = grantsLease ? pal.color(QPalette::Highlight) : muted;
            if (!grantCol.isValid()) grantCol = fg;
            auto *grantLbl = new QLabel(grant.trimmed(), m_card);
            grantLbl->setWordWrap(true);
            QFont grantFont = metaFont;
            if (grantsLease) grantFont.setWeight(QFont::DemiBold);
            grantLbl->setFont(grantFont);
            grantLbl->setStyleSheet(QStringLiteral("color: %1;").arg(grantCol.name(QColor::HexArgb)));
            layout->addWidget(grantLbl);
        }

        // Row 3 (2C unified auth box): wrapped in a shake container for horizontal feedback
        m_shakeWrap = new QWidget(m_card);
        m_shakeLayout = new QHBoxLayout(m_shakeWrap);
        m_shakeLayout->setContentsMargins(0, 0, 0, 0);
        m_shakeLayout->setSpacing(0);

        m_authBox = new QFrame(m_shakeWrap);
        m_authBox->setObjectName(QStringLiteral("authBox"));
        m_authBox->setFixedHeight(34);
        applyAuthBoxStyle(m_borderNormal);

        auto *authLayout = new QHBoxLayout(m_authBox);
        authLayout->setContentsMargins(10, 0, 7, 0);
        authLayout->setSpacing(8);

        m_pwEdit = new SecureLineEdit(m_authBox);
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

        m_shakeLayout->addWidget(m_authBox);
        layout->addWidget(m_shakeWrap);

        // Damped horizontal shake timer (~260ms)
        m_shakeTimer.setInterval(16);
        connect(&m_shakeTimer, &QTimer::timeout, this, [this]() {
            ++m_shakeStep;
            static constexpr int kOffsets[] = {5, -5, 4, -4, 3, -3, 2, -2, 1, -1, 0};
            static constexpr int kCount = static_cast<int>(sizeof(kOffsets) / sizeof(kOffsets[0]));
            if (m_shakeStep >= kCount) {
                m_shakeLayout->setContentsMargins(0, 0, 0, 0);
                m_shakeTimer.stop();
                return;
            }
            const int dx = kOffsets[m_shakeStep];
            if (dx >= 0) {
                m_shakeLayout->setContentsMargins(dx, 0, 0, 0);
            } else {
                m_shakeLayout->setContentsMargins(0, 0, -dx, 0);
            }
        });

        // Timer to clear temporary placeholder feedback
        m_hintTimer.setSingleShot(true);
        connect(&m_hintTimer, &QTimer::timeout, this, [this]() {
            if (!m_done) {
                applyAuthBoxStyle(m_borderNormal);
                if (m_fpWidget->state() == FingerprintWidget::State::Error) {
                    m_fpWidget->setState(m_hasFprint ? FingerprintWidget::State::Ready
                                                     : FingerprintWidget::State::Unavailable);
                }
                if (m_fpWidget->state() != FingerprintWidget::State::Unavailable) {
                    m_pwEdit->setPlaceholderText(QStringLiteral("Password"));
                }
            }
        });

        connect(m_pwEdit, &QLineEdit::returnPressed, this, [this]() {
            if (m_done) return;
            if (!m_pwEdit->hasSecret()) return;
            m_pwEdit->setEnabled(false);
            QString pw = m_pwEdit->takeSecret();
            emitPassword(pw);
        });

        m_pwEdit->installEventFilter(this);

        // After a close or match mid-typing: keep the keyboard grab until typing stops,
        // so the rest of the password is not delivered to the window underneath.
        m_holdIdleTimer.setSingleShot(true);
        connect(&m_holdIdleTimer, &QTimer::timeout, qApp, &QCoreApplication::quit);
        m_holdMaxTimer.setSingleShot(true);
        connect(&m_holdMaxTimer, &QTimer::timeout, qApp, &QCoreApplication::quit);

        adjustSize();
        // Size the fixed-width window from height-for-width so wrapped command / cwd text fits.
        if (QLayout *lay = this->layout(); lay && lay->hasHeightForWidth()) {
            resize(width(), lay->totalHeightForWidth(width()));
        }
    }

    // Report {"type":"shown"} once the compositor has actually exposed the surface.
    void watchExposure(QWindow *wh) {
        m_window = wh;
        wh->installEventFilter(this);
    }

    void focusPassword() {
        m_pwEdit->setFocus(Qt::ActiveWindowFocusReason);
    }

    void handleDaemonStatus(const QString &state, const QString &hint) {
        if (m_holding) return;
        // Closing while the user is still typing (remote cancel, or a fingerprint match
        // mid-password): wipe and keep swallowing keys so the rest of the password does not
        // reach the window underneath. A submitted password has already left the field.
        const bool closing = state == QStringLiteral("close") || state == QStringLiteral("matched");
        if (closing && !m_pwEdit->text().isEmpty()) {
            beginKeyboardHold(state == QStringLiteral("matched") ? QStringLiteral("Approved")
                                                                 : QStringLiteral("Request cancelled"));
            return;
        }
        if (state == QStringLiteral("matched") || state == QStringLiteral("close")) {
            // Disappearing immediately is the confirmation
            m_done = true;
            m_pwEdit->wipe();
            qApp->quit();
            return;
        }
        if (state == QStringLiteral("arming")) {
            if (m_fpWidget->state() != FingerprintWidget::State::Error) {
                m_fpWidget->setState(FingerprintWidget::State::Arming);
            }
            return;
        }
        if (state == QStringLiteral("ready")) {
            m_hasFprint = true;
            m_fpWidget->setState(FingerprintWidget::State::Ready);
            applyAuthBoxStyle(m_borderNormal);
            if (!m_hintTimer.isActive()) {
                m_pwEdit->setPlaceholderText(QStringLiteral("Password"));
            }
            return;
        }
        if (state == QStringLiteral("reading")) {
            m_fpWidget->setState(FingerprintWidget::State::Reading);
            return;
        }
        if (state == QStringLiteral("retry")) {
            m_fpWidget->setState(FingerprintWidget::State::Error);
            applyAuthBoxStyle(m_borderError);
            triggerShake();
            m_pwEdit->setPlaceholderText(hint.isEmpty() ? QStringLiteral("No match — try again") : hint);
            m_hintTimer.start(1800);
            return;
        }
        if (state == QStringLiteral("pw_failed")) {
            m_pwEdit->wipe();
            m_pwEdit->setEnabled(true);
            m_pwEdit->setFocus();
            applyAuthBoxStyle(m_borderError);
            triggerShake();
            m_pwEdit->setPlaceholderText(QStringLiteral("Wrong password"));
            m_hintTimer.start(1800);
            return;
        }
        if (state == QStringLiteral("unavailable")) {
            m_hasFprint = false;
            m_hintTimer.stop();
            applyAuthBoxStyle(m_borderNormal);
            m_fpWidget->setState(FingerprintWidget::State::Unavailable);
            m_pwEdit->setPlaceholderText(hint.isEmpty() ? QStringLiteral("Use password") : hint);
            return;
        }
    }

    void cancelAndQuit() {
        if (m_done) return;
        m_done = true;
        m_pwEdit->wipe();
        QJsonObject msg;
        msg[QStringLiteral("type")] = QStringLiteral("cancel");
        emitJson(msg);
        qApp->quit();
    }

protected:
    bool eventFilter(QObject *obj, QEvent *ev) override {
        if (m_holding) {
            switch (ev->type()) {
            case QEvent::KeyPress: {
                const int key = static_cast<QKeyEvent *>(ev)->key();
                if (key == Qt::Key_Return || key == Qt::Key_Enter || key == Qt::Key_Escape) {
                    qApp->quit();
                } else {
                    m_holdIdleTimer.start(kHoldIdleMs);
                }
                return true;
            }
            case QEvent::KeyRelease:
            case QEvent::ShortcutOverride:
            case QEvent::InputMethod:
                return true;
            default:
                break;
            }
        }
        if (obj == m_window && ev->type() == QEvent::Expose && !m_shownSent) {
            QTimer::singleShot(0, this, [this]() {
                if (m_shownSent || !m_window || !m_window->isExposed()) return;
                m_shownSent = true;
                QJsonObject msg;
                msg[QStringLiteral("type")] = QStringLiteral("shown");
                emitJson(msg);
            });
        }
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
    static constexpr int kHoldIdleMs = 1500;
    static constexpr int kHoldMaxMs = 3000;

    void beginKeyboardHold(const QString &notice) {
        m_done = true;
        m_holding = true;
        m_hintTimer.stop();
        m_shakeTimer.stop();
        m_shakeLayout->setContentsMargins(0, 0, 0, 0);
        m_pwEdit->wipe();
        m_pwEdit->setEnabled(true);
        m_pwEdit->setReadOnly(true);
        m_pwEdit->setPlaceholderText(notice);
        m_fpWidget->setState(FingerprintWidget::State::Unavailable);
        applyAuthBoxStyle(m_borderNormal);
        m_pwEdit->setFocus();
        // Swallow every key event application-wide while holding the grab.
        qApp->installEventFilter(this);
        m_holdIdleTimer.start(kHoldIdleMs);
        m_holdMaxTimer.start(kHoldMaxMs);
    }

    void applyAuthBoxStyle(const QString &borderCss) {
        m_authBox->setStyleSheet(QStringLiteral(
            "#authBox { background-color: %1; border: 1px solid %2; border-radius: 7px; }")
            .arg(m_codeBgCss, borderCss));
    }

    void triggerShake() {
        m_shakeStep = -1;
        m_shakeTimer.start();
    }

    bool m_hasFprint = true;
    bool m_done = false;
    bool m_holding = false;
    bool m_shownSent = false;
    QWindow *m_window = nullptr;
    QTimer m_holdIdleTimer;
    QTimer m_holdMaxTimer;
    int m_shakeStep = 0;
    QString m_borderNormal;
    QString m_borderError;
    QString m_codeBgCss;
    QFrame *m_card = nullptr;
    QWidget *m_shakeWrap = nullptr;
    QHBoxLayout *m_shakeLayout = nullptr;
    QFrame *m_authBox = nullptr;
    SecureLineEdit *m_pwEdit = nullptr;
    FingerprintWidget *m_fpWidget = nullptr;
    QTimer m_shakeTimer;
    QTimer m_hintTimer;
};

} // namespace

int main(int argc, char **argv) {
    // Keep the typed password out of core dumps and away from same-uid ptrace/proc/<pid>/mem.
    // Fail closed: never take a password without both protections in place.
    if (::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return 1;
    }
    const struct rlimit noCore = {0, 0};
    if (::setrlimit(RLIMIT_CORE, &noCore) != 0) {
        return 1;
    }

    // All stdin goes through ::read() into stdinBuf: status lines that arrive together with
    // the init line stay in stdinBuf instead of being stranded in a stdio buffer.
    QByteArray stdinBuf;
    qsizetype initEnd;
    while ((initEnd = stdinBuf.indexOf('\n')) < 0) {
        char buf[4096];
        const ssize_t n = ::read(STDIN_FILENO, buf, sizeof(buf));
        if (n > 0) {
            stdinBuf.append(buf, static_cast<qsizetype>(n));
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return 1;
        }
    }
    const QJsonDocument doc = QJsonDocument::fromJson(stdinBuf.left(initEnd));
    stdinBuf.remove(0, initEnd + 1);
    if (!doc.isObject()) {
        return 1;
    }
    const QJsonObject init = doc.object();
    const QString threadTitle = init.value(QStringLiteral("thread")).toString(QStringLiteral("asudo"));
    const QString command = init.value(QStringLiteral("command")).toString();
    const QString cwd = init.value(QStringLiteral("cwd")).toString();
    const QString reason = init.value(QStringLiteral("reason")).toString();
    const QString grant = init.value(QStringLiteral("grant")).toString();
    const bool hasFprint = init.value(QStringLiteral("fprint")).toBool(true);
    const QJsonObject stdinInfo = init.value(QStringLiteral("stdin")).toObject();

    // Without wlr-layer-shell the HUD cannot grab the keyboard; let the daemon use Polkit.
    // When WAYLAND_SOCKET is set, wl_display_connect(nullptr) would consume and close that
    // single pre-connected fd, so let QApplication adopt it first and probe Qt's wl_display.
    const bool usingWaylandSocket = std::getenv("WAYLAND_SOCKET") != nullptr;
    if (!usingWaylandSocket && !compositorHasLayerShell()) {
        std::fprintf(stderr, "asudo-prompt: compositor lacks zwlr_layer_shell_v1\n");
        return kExitNoLayerShell;
    }

    QApplication app(argc, argv);
    if (QGuiApplication::platformName() != QStringLiteral("wayland")) {
        std::fprintf(stderr, "asudo-prompt: not running on the Wayland platform plugin\n");
        return kExitNoLayerShell;
    }
    if (usingWaylandSocket) {
        auto *wlApp = app.nativeInterface<QNativeInterface::QWaylandApplication>();
        if (!wlApp || !probeDisplayForLayerShell(wlApp->display())) {
            std::fprintf(stderr, "asudo-prompt: compositor lacks zwlr_layer_shell_v1\n");
            return kExitNoLayerShell;
        }
    }

    PromptHud hud(threadTitle, command, cwd, reason, grant, hasFprint, stdinInfo);

    hud.winId();
    QWindow *wh = hud.windowHandle();
    LayerShellQt::Window *ls = wh ? LayerShellQt::Window::get(wh) : nullptr;
    if (!ls) {
        std::fprintf(stderr, "asudo-prompt: LayerShellQt window unavailable\n");
        return kExitNoLayerShell;
    }
    ls->setLayer(LayerShellQt::Window::LayerOverlay);
    ls->setAnchors(LayerShellQt::Window::AnchorTop);
    ls->setMargins(QMargins(0, 14, 0, 0));
    ls->setKeyboardInteractivity(LayerShellQt::Window::KeyboardInteractivityExclusive);
    ls->setWantsToBeOnActiveScreen(true);
    ls->setScope(QStringLiteral("asudo-prompt"));
    ls->setCloseOnDismissed(true);
    hud.watchExposure(wh);

    int flags = ::fcntl(STDIN_FILENO, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK);
    }
    auto *notifier = new QSocketNotifier(STDIN_FILENO, QSocketNotifier::Read, &hud);
    bool stdinEof = false;
    auto drainStdin = [&hud, &stdinBuf, &stdinEof, notifier]() {
        while (!stdinEof) {
            char buf[1024];
            const ssize_t n = ::read(STDIN_FILENO, buf, sizeof(buf));
            if (n > 0) {
                stdinBuf.append(buf, static_cast<qsizetype>(n));
            } else if (n == 0) {
                stdinEof = true;
                notifier->setEnabled(false);
            } else if (errno != EINTR) {
                break;
            }
        }
        // Every complete status line is handled, including ones that arrived just before EOF.
        qsizetype nl;
        while ((nl = stdinBuf.indexOf('\n')) >= 0) {
            QByteArray line = stdinBuf.left(nl);
            stdinBuf.remove(0, nl + 1);
            const QJsonDocument d = QJsonDocument::fromJson(line);
            if (d.isObject()) {
                const QJsonObject o = d.object();
                if (o.value(QStringLiteral("type")).toString() == QStringLiteral("status")) {
                    hud.handleDaemonStatus(
                        o.value(QStringLiteral("state")).toString(),
                        o.value(QStringLiteral("hint")).toString());
                }
            }
        }
        // The daemon is gone: close as a remote close would, which keeps holding the
        // keyboard while the user is typing or a hold is already running.
        if (stdinEof) hud.handleDaemonStatus(QStringLiteral("close"), QString());
    };
    QObject::connect(notifier, &QSocketNotifier::activated, &hud, drainStdin);
    // Status lines read together with the init line; run once the event loop is up so quit() works.
    QTimer::singleShot(0, &hud, drainStdin);

    hud.show();
    hud.focusPassword();
    return app.exec();
}
