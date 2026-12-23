#include "server/qr_terminal.hpp"
#include "qrcodegen.hpp"

#include <sstream>

namespace landrop {

using qrcodegen::QrCode;

TerminalQr render_qr_terminal_lines(const std::string& text, int border) {
    const QrCode qr = QrCode::encodeText(text.c_str(), QrCode::Ecc::LOW);
    const int size = qr.getSize();

    constexpr const char* kWhite = "\x1b[107m";
    constexpr const char* kBlack = "\x1b[40m";
    constexpr const char* kReset = "\x1b[0m";

    TerminalQr out;
    out.visible_width = (size + border * 2) * 2;
    out.lines.reserve(static_cast<std::size_t>(size + border * 2));

    for (int y = -border; y < size + border; ++y) {
        std::string line;
        int last_color = -1;
        for (int x = -border; x < size + border; ++x) {
            bool dark = (x >= 0 && y >= 0 && x < size && y < size) && qr.getModule(x, y);
            int cur_color = dark ? 1 : 0;
            if (cur_color != last_color) {
                line += (dark ? kBlack : kWhite);
                last_color = cur_color;
            }
            line += "  ";
        }
        line += kReset;
        out.lines.push_back(std::move(line));
    }
    return out;
}

std::string render_qr_terminal(const std::string& text) {
    auto qr = render_qr_terminal_lines(text, 1);
    std::ostringstream oss;
    for (const auto& l : qr.lines) {
        oss << "  " << l << '\n';
    }
    return oss.str();
}

std::string render_qr_svg(const std::string& text, int border) {
    const QrCode qr = QrCode::encodeText(text.c_str(), QrCode::Ecc::LOW);
    const int size = qr.getSize();
    const int view = size + border * 2;

    std::ostringstream oss;
    oss << "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 " << view << " " << view
        << "\" shape-rendering=\"crispEdges\">"
        << "<rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>"
        << "<path d=\"";
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            if (qr.getModule(x, y)) {
                oss << "M" << (x + border) << "," << (y + border) << "h1v1h-1z";
            }
        }
    }
    oss << "\" fill=\"#0f172a\"/></svg>";
    return oss.str();
}

} // namespace landrop
