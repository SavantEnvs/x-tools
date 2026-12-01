// Fuzzes the saved TextItem path (src/common/x.cpp): a preset/emitter/responder item is stored as a
// JSON object; xLoadTextItem() reads it back and xTextItem2array()/xTextItem2string() cook it
// (text-format conversion via xString2bytes, escape handling incl. xTools::cEscape, affixes, CRC).
// An input that does not start with '{' instead drives the raw byte<->text conversions on
// received data: byte0 = text format, rest = payload, through xBytes2string, xString2bytes,
// xCookedEscapeCharacter and cEscape.
#include <cstddef>
#include <cstdint>

#include <QByteArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QString>

#include "common/x.h"
#include "utilities/escape.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    if (n < 1) {
        return -1;
    }
    QByteArray out;
    if (d[0] == '{') {
        const QByteArray json(reinterpret_cast<const char *>(d), static_cast<qsizetype>(n));
        const QJsonDocument doc = QJsonDocument::fromJson(json);
        if (!doc.isObject()) {
            return -1;
        }
        const TextItem item = xLoadTextItem(doc.object());
        out += xTextItem2array(item);
        out += xTextItem2string(item).toUtf8();
        out += QJsonDocument(xSaveTextItem(item)).toJson();
    } else {
        const int format = d[0] % 16;
        const int escape = (d[0] >> 4) % 8;
        const QByteArray bytes(reinterpret_cast<const char *>(d) + 1, static_cast<qsizetype>(n - 1));
        const QString text = xBytes2string(bytes, format);
        out += xString2bytes(text, format);
        out += xString2bytes(QString::fromUtf8(bytes), format);
        out += xCookedEscapeCharacter(QString::fromUtf8(bytes), escape).toUtf8();
        out += xTools::cEscape(QString::fromUtf8(bytes)).toUtf8();
    }
    return out.size() > 0x7fffffff ? 1 : 0;
}
