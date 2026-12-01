// Fuzzes xTools::CRC::calculate(const Context&) (src/utilities/crc.cpp): the start/end index
// slicing, every CRC/SUM/LRC algorithm and the result byte-order handling. This is the routine the
// TextItem, CRC assistant and flow checker nodes call on device bytes.
// Layout: byte0 bit0 = bigEndian, byte1 = algorithm (index into CRC::supportedAlgorithms(true,true)),
// byte2/byte3 = startIndex/endIndex as signed 8-bit, rest = data.
#include <cstddef>
#include <cstdint>

#include <QByteArray>
#include <QList>

#include "utilities/crc.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    if (n < 4) {
        return -1;
    }
    static const QList<int> algorithms = xTools::CRC::supportedAlgorithms(true, true);
    const QByteArray data(reinterpret_cast<const char *>(d) + 4, static_cast<qsizetype>(n - 4));

    xTools::CRC::Context ctx;
    ctx.bigEndian = d[0] & 1;
    ctx.algorithm = static_cast<xTools::CRC::Algorithm>(algorithms.at(d[1] % algorithms.size()));
    ctx.startIndex = static_cast<int8_t>(d[2]);
    ctx.endIndex = static_cast<int8_t>(d[3]);
    ctx.data = data;
    QByteArray r = xTools::CRC::calculate(ctx);

    // The Q_INVOKABLE overload scripts use (whole buffer, raw int algorithm).
    r += xTools::CRC::calculate(data, static_cast<int>(ctx.algorithm), ctx.bigEndian);
    return r.size() > 0x7fffffff ? 1 : 0;
}
