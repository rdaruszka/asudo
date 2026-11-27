// asudo-fprint: Direct D-Bus fprintd verification helper (Qt6Core + Qt6DBus)
//
// Run by asudo-daemon as root: asudo-fprint <username> [max_attempts]
// Emits newline-delimited JSON on stdout:
//   {"type":"state","state":"arming"|"ready"|"reading"}
//   {"type":"failed","code":"verify-no-match","hint":"No match","finger_present":true}
//   {"type":"matched"}
//   {"type":"unavailable","reason":"busy"|"no_fingers"|"max_retries"|"..."}
// Exits 0 ONLY on genuine hardware verify-match; non-zero otherwise.

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSocketNotifier>
#include <QTimer>

#include <csignal>
#include <sys/socket.h>
#include <unistd.h>

namespace {

int g_sigFd[2] = {-1, -1};

void handleSignal(int) {
    char b = 1;
    ssize_t n = ::write(g_sigFd[0], &b, 1);
    (void)n;
}

void emitJson(const QJsonObject &obj) {
    QByteArray line = QJsonDocument(obj).toJson(QJsonDocument::Compact);
    line.append('\n');
    ssize_t n = ::write(STDOUT_FILENO, line.constData(), static_cast<size_t>(line.size()));
    (void)n;
}

QString hintForCode(const QString &code) {
    if (code == QStringLiteral("verify-no-match")) return QStringLiteral("No match");
    if (code == QStringLiteral("verify-finger-not-centered")) return QStringLiteral("Center finger");
    if (code == QStringLiteral("verify-swipe-too-short")) return QStringLiteral("Hold slightly longer");
    if (code == QStringLiteral("verify-remove-finger")) return QStringLiteral("Lift finger");
    return QStringLiteral("Try again");
}

class FprintVerifier : public QObject {
    Q_OBJECT
public:
    FprintVerifier(const QString &username, int maxAttempts, QObject *parent = nullptr)
        : QObject(parent), m_username(username), m_maxAttempts(maxAttempts) {}

    bool start() {
        QDBusConnection bus = QDBusConnection::systemBus();
        if (!bus.isConnected()) {
            emitUnavailable(QStringLiteral("dbus_unavailable"));
            return false;
        }

        QDBusInterface mgr(
            QStringLiteral("net.reactivated.Fprint"),
            QStringLiteral("/net/reactivated/Fprint/Manager"),
            QStringLiteral("net.reactivated.Fprint.Manager"),
            bus);
        QDBusReply<QDBusObjectPath> devReply = mgr.call(QStringLiteral("GetDefaultDevice"));
        if (!devReply.isValid()) {
            emitUnavailable(QStringLiteral("no_device"));
            return false;
        }
        m_devPath = devReply.value().path();

        m_dev = new QDBusInterface(
            QStringLiteral("net.reactivated.Fprint"),
            m_devPath,
            QStringLiteral("net.reactivated.Fprint.Device"),
            bus,
            this);

        // Verify the user has at least one enrolled finger before claiming
        QDBusReply<QStringList> fingersReply = m_dev->call(QStringLiteral("ListEnrolledFingers"), m_username);
        if (!fingersReply.isValid() || fingersReply.value().isEmpty()) {
            emitUnavailable(QStringLiteral("no_fingers"));
            return false;
        }

        emitState(QStringLiteral("arming"));

        QDBusReply<void> claimReply = m_dev->call(QStringLiteral("Claim"), m_username);
        if (!claimReply.isValid()) {
            emitUnavailable(QStringLiteral("busy"));
            return false;
        }
        m_claimed = true;

        bus.connect(
            QStringLiteral("net.reactivated.Fprint"),
            m_devPath,
            QStringLiteral("org.freedesktop.DBus.Properties"),
            QStringLiteral("PropertiesChanged"),
            this,
            SLOT(onPropertiesChanged(QString, QVariantMap, QStringList)));

        bus.connect(
            QStringLiteral("net.reactivated.Fprint"),
            m_devPath,
            QStringLiteral("net.reactivated.Fprint.Device"),
            QStringLiteral("VerifyStatus"),
            this,
            SLOT(onVerifyStatus(QString, bool)));

        startVerify();
        return true;
    }

    void shutdownAndExit(int code) {
        if (m_exiting) return;
        m_exiting = true;
        if (m_dev) {
            if (m_verifying) {
                m_dev->call(QStringLiteral("VerifyStop"));
                m_verifying = false;
            }
            if (m_claimed) {
                m_dev->call(QStringLiteral("Release"));
                m_claimed = false;
            }
        }
        QCoreApplication::exit(code);
    }

public Q_SLOTS:
    void onPropertiesChanged(const QString &iface,
                             const QVariantMap &changed,
                             const QStringList &) {
        if (m_exiting || iface != QStringLiteral("net.reactivated.Fprint.Device")) {
            return;
        }
        if (changed.contains(QStringLiteral("finger-present"))) {
            m_fingerPresent = changed.value(QStringLiteral("finger-present")).toBool();
            if (m_fingerPresent && m_fingerNeeded && !m_waitingRearm) {
                emitState(QStringLiteral("reading"));
            } else if (!m_fingerPresent && m_waitingLiftToRearm) {
                m_waitingLiftToRearm = false;
                startVerify();
            }
        }
        if (changed.contains(QStringLiteral("finger-needed"))) {
            m_fingerNeeded = changed.value(QStringLiteral("finger-needed")).toBool();
            if (m_fingerNeeded && !m_fingerPresent && !m_waitingRearm) {
                emitState(QStringLiteral("ready"));
            }
        }
    }

    void onVerifyStatus(const QString &result, bool done) {
        if (m_exiting) return;

        if (result == QStringLiteral("verify-match")) {
            emitJson({{QStringLiteral("type"), QStringLiteral("matched")}});
            shutdownAndExit(0);
            return;
        }

        const bool isRetryable =
            result == QStringLiteral("verify-no-match") ||
            result == QStringLiteral("verify-retry-scan") ||
            result == QStringLiteral("verify-swipe-too-short") ||
            result == QStringLiteral("verify-finger-not-centered") ||
            result == QStringLiteral("verify-remove-finger");

        if (!isRetryable) {
            emitUnavailable(result);
            shutdownAndExit(1);
            return;
        }

        if (done) {
            ++m_attempts;
        }

        emitJson({
            {QStringLiteral("type"), QStringLiteral("failed")},
            {QStringLiteral("code"), result},
            {QStringLiteral("hint"), hintForCode(result)},
            {QStringLiteral("finger_present"), m_fingerPresent},
        });

        if (!done) {
            // Non-terminal retry (e.g. partial scan): sensor stays active.
            return;
        }

        if (m_attempts >= m_maxAttempts) {
            emitUnavailable(QStringLiteral("max_retries"));
            shutdownAndExit(1);
            return;
        }

        // Stop this completed verify cycle asynchronously while keeping device Claimed,
        // then immediately re-arm once stopped (and finger lifted).
        m_waitingRearm = true;
        m_verifying = false;
        QDBusPendingCall stopCall = m_dev->asyncCall(QStringLiteral("VerifyStop"));
        auto *watcher = new QDBusPendingCallWatcher(stopCall, this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher]() {
            watcher->deleteLater();
            if (m_exiting) return;
            if (m_fingerPresent) {
                m_waitingLiftToRearm = true;
                // Safety fallback if driver doesn't emit finger-present=false cleanly
                QTimer::singleShot(1800, this, [this]() {
                    if (!m_exiting && m_waitingLiftToRearm) {
                        m_waitingLiftToRearm = false;
                        startVerify();
                    }
                });
            } else {
                QTimer::singleShot(80, this, [this]() {
                    if (!m_exiting) startVerify();
                });
            }
        });
    }

private:
    void startVerify() {
        if (m_exiting || !m_dev) return;
        m_waitingRearm = false;
        m_waitingLiftToRearm = false;
        QDBusPendingCall call = m_dev->asyncCall(QStringLiteral("VerifyStart"), QStringLiteral("any"));
        auto *watcher = new QDBusPendingCallWatcher(call, this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher]() {
            QDBusPendingReply<void> reply = *watcher;
            watcher->deleteLater();
            if (m_exiting) return;
            if (reply.isError()) {
                emitUnavailable(QStringLiteral("verify_start_failed"));
                shutdownAndExit(1);
                return;
            }
            m_verifying = true;
            // Some drivers set finger-needed before or right as VerifyStart returns;
            // check current property as well so we never stay stuck in 'arming'.
            if (m_dev->property("finger-needed").toBool() && !m_fingerPresent) {
                m_fingerNeeded = true;
                emitState(QStringLiteral("ready"));
            }
        });
    }

    static void emitState(const QString &state) {
        emitJson({
            {QStringLiteral("type"), QStringLiteral("state")},
            {QStringLiteral("state"), state},
        });
    }

    static void emitUnavailable(const QString &reason) {
        emitJson({
            {QStringLiteral("type"), QStringLiteral("unavailable")},
            {QStringLiteral("reason"), reason},
        });
    }

    QString m_username;
    int m_maxAttempts = 5;
    int m_attempts = 0;
    QString m_devPath;
    QDBusInterface *m_dev = nullptr;
    bool m_claimed = false;
    bool m_verifying = false;
    bool m_fingerNeeded = false;
    bool m_fingerPresent = false;
    bool m_waitingRearm = false;
    bool m_waitingLiftToRearm = false;
    bool m_exiting = false;
};

} // namespace

int main(int argc, char **argv) {
    if (argc < 2) {
        return 2;
    }
    const QString username = QString::fromUtf8(argv[1]);
    int maxAttempts = 5;
    if (argc >= 3) {
        bool ok = false;
        int parsed = QString::fromUtf8(argv[2]).toInt(&ok);
        if (ok && parsed > 0 && parsed <= 20) {
            maxAttempts = parsed;
        }
    }

    QCoreApplication app(argc, argv);

    FprintVerifier verifier(username, maxAttempts);

    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, g_sigFd) == 0) {
        std::signal(SIGTERM, handleSignal);
        std::signal(SIGINT, handleSignal);
        auto *sn = new QSocketNotifier(g_sigFd[1], QSocketNotifier::Read, &app);
        QObject::connect(sn, &QSocketNotifier::activated, &app, [&verifier, sn]() {
            sn->setEnabled(false);
            char tmp;
            ssize_t n = ::read(g_sigFd[1], &tmp, 1);
            (void)n;
            verifier.shutdownAndExit(130);
        });
    }

    if (!verifier.start()) {
        return 1;
    }
    return app.exec();
}

#include "asudo_fprint.moc"
