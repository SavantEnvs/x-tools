// Fuzzes Tftp::parsePacket (src/tools/tftp/common/tftpcommon.cpp), the first thing the TFTP
// server and client run on every received UDP datagram, then the follow-up the server does with a
// request's file name (sanitizeRelativePath) and a re-encode of the parsed packet.
#include <cstddef>
#include <cstdint>

#include <QByteArray>

#include "tools/tftp/common/tftpcommon.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)
{
    const QByteArray datagram(reinterpret_cast<const char *>(d), static_cast<qsizetype>(n));
    Tftp::Packet p;
    if (!Tftp::parsePacket(datagram, &p)) {
        return 0;
    }
    QByteArray out;
    switch (p.opcode) {
    case Tftp::Opcode::ReadRequest:
    case Tftp::Opcode::WriteRequest:
        out = Tftp::makeRequest(p.opcode, Tftp::sanitizeRelativePath(p.fileName), p.options);
        break;
    case Tftp::Opcode::Data:
        out = Tftp::makeData(p.block, p.payload);
        break;
    case Tftp::Opcode::Ack:
        out = Tftp::makeAck(p.block);
        break;
    case Tftp::Opcode::Error:
        out = Tftp::makeError(static_cast<Tftp::ErrorCode>(p.errorCode), p.errorMessage);
        break;
    case Tftp::Opcode::OptionAck:
        out = Tftp::makeOack(p.options);
        break;
    }
    return out.size() > 0x7fffffff ? 1 : 0;
}
