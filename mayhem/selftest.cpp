// Known-answer tests over the x-tools code the fuzz targets reach (upstream ships no test suite).
// Built by build.sh with normal flags; run by test.sh, which counts the PASS/FAIL lines.
#include <cstdio>

#include <QByteArray>
#include <QJsonDocument>
#include <QList>
#include <QString>

#include "common/x.h"
#include "page/charts/common/chartdatahandler.h"
#include "tools/tftp/common/tftpcommon.h"
#include "utilities/crc.h"
#include "utilities/escape.h"

static int failures = 0;

static void check(const char *name, bool ok)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) {
        failures++;
    }
}

static QByteArray crc(xTools::CRC::Algorithm a, const QByteArray &data, bool be, int s = 0, int e = 0)
{
    xTools::CRC::Context ctx{be, a, s, e, data};
    return xTools::CRC::calculate(ctx);
}

class Chart : public ChartDataHandler
{
public:
    QList<double> values;
    QList<QPointF> points;
    Chart()
    {
        connect(this, &ChartDataHandler::newValues, [this](const QList<double> &v) { values += v; });
        connect(this, &ChartDataHandler::newPoints, [this](const QList<QPointF> &p) { points += p; });
    }
    void textY(QByteArray b) { handleTextY(b); }
    void binaryY(QByteArray b) { handleBinaryY(b); }
    void textXY(QByteArray b) { handleTextXY(b); }
};

int main()
{
    using A = xTools::CRC::Algorithm;
    const QByteArray check9("123456789");
    check("crc32 big endian", crc(A::CRC_32, check9, true).toHex() == "cbf43926");
    check("crc32 little endian", crc(A::CRC_32, check9, false).toHex() == "2639f4cb");
    check("crc16 modbus", crc(A::CRC_16_MODBUS, check9, true).toHex() == "4b37");
    check("crc16 xmodem", crc(A::CRC_16_XMODEM, check9, true).toHex() == "31c3");
    check("crc8", crc(A::CRC_8, check9, true).toHex() == "f4");
    check("crc32 start/end slice",
          crc(A::CRC_32, QByteArray("xx123456789yyy"), true, 2, 3).toHex() == "cbf43926");
    check("sum8", crc(A::SUM_8, QByteArray::fromHex("0102fe"), true).toHex() == "01");
    check("crc out-of-range slice = crc of nothing",
          crc(A::CRC_32, QByteArray("ab"), true, 5, 5) == crc(A::CRC_32, QByteArray(), true));

    check("hex string to bytes", xString2bytes("41 42 7a", int(TextFormat::Hex)) == "ABz");
    check("bytes to hex string", xBytes2string("ABz", int(TextFormat::Hex)).trimmed() == "41 42 7A");
    check("bytes to bin string",
          xBytes2string("A", int(TextFormat::Bin)).trimmed() == "01000001");
    check("c escape", xTools::cEscape("a\\tb\\x41\\n") == QString("a\tbA\n"));

    const QByteArray item = R"({"text":"31 32 33 34 35 36 37 38 39","textFormat":3,"escapeCharacter":0,
        "prefix":0,"suffix":3,"crcEnable":true,"crcAlgorithm":13,"crcBigEndian":true,
        "crcStartIndex":0,"crcEndIndex":0})";
    const TextItem ti = xLoadTextItem(QJsonDocument::fromJson(item).object());
    check("text item load", ti.text == "31 32 33 34 35 36 37 38 39" && ti.crc.enable);
    check("text item to array", xTextItem2array(ti).toHex() == "313233343536373839cbf439260d0a");

    Tftp::Packet p;
    const QByteArray rrq("\x00\x01" "dir//../a.txt\0" "OCTET\0" "BlkSize\0" "1024\0", 35);
    check("tftp rrq parse", Tftp::parsePacket(rrq, &p) && p.opcode == Tftp::Opcode::ReadRequest
                                && p.fileName == "dir//../a.txt" && p.mode == "octet"
                                && p.options.value("blksize") == "1024");
    check("tftp sanitize path", Tftp::sanitizeRelativePath("/dir//../a.txt") == "a.txt");
    check("tftp data parse", Tftp::parsePacket(Tftp::makeData(7, "xyz"), &p)
                                 && p.opcode == Tftp::Opcode::Data && p.block == 7 && p.payload == "xyz");
    check("tftp short ack rejected", !Tftp::parsePacket(QByteArray("\x00\x04\x00", 3), &p));
    check("tftp error parse", Tftp::parsePacket(Tftp::makeError(Tftp::ErrorCode::DiskFull, " full "), &p)
                                  && p.errorCode == 3 && p.errorMessage.startsWith("full"));

    Chart c;
    c.textY("1.5, 2,,-3\n4");
    check("chart text y", c.values == QList<double>({1.5, 2.0, -3.0}));
    c.values.clear();
    c.binaryY(QByteArray::fromHex("0000803f000000400000807f"));
    check("chart binary y", c.values == QList<double>({1.0, 2.0}));
    c.textXY("1,2,3,4\n");
    check("chart text xy", c.points.size() == 2 && c.points.at(1) == QPointF(3, 4));

    return failures == 0 ? 0 : 1;
}
