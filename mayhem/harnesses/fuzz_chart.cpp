// Fuzzes the chart page's stream decoder (src/page/charts/common/chartdatahandler.cpp): device
// bytes are cached by inputBytes() and split into frames (binary float frames ended by 00 00 80 7f,
// or comma-separated text lines) by handleBinaryY/TextY/BinaryXY/TextXY. Upstream drives those
// from a QThread with a 50 ms timer; the harness calls the same handler for the selected format
// directly, on a fresh handler per input. byte0 % 4 = DataFormat (setDataFormat), rest = bytes.
#include <cstddef>
#include <cstdint>

#include <QByteArray>

#include "page/charts/common/chartdatahandler.h"

namespace {
class Handler : public ChartDataHandler
{
public:
    void feed(const QByteArray &bytes)
    {
        QByteArray cache = bytes;
        switch (static_cast<DataFormat>(dataFormat())) {
        case DataFormat::BinaryY:
            handleBinaryY(cache);
            break;
        case DataFormat::TextY:
            handleTextY(cache);
            break;
        case DataFormat::BinaryXY:
            handleBinaryXY(cache);
            break;
        case DataFormat::TextXY:
            handleTextXY(cache);
            break;
        }
    }
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    if (n < 1) {
        return -1;
    }
    const QByteArray bytes(reinterpret_cast<const char *>(d) + 1, static_cast<qsizetype>(n - 1));
    Handler h;
    h.setDataFormat(d[0] % 4);
    h.inputBytes(bytes);
    h.feed(bytes);
    return 0;
}
