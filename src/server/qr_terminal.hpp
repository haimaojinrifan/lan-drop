#pragma once
#include <string>
#include <vector>

namespace landrop {

struct TerminalQr {
    std::vector<std::string> lines;
    int visible_width = 0; // display columns per line
};

// Renders a crisp ANSI-colored ASCII-space QR code split into lines (no trailing newline).
TerminalQr render_qr_terminal_lines(const std::string& text, int border = 1);

// Convenience helper returning the joined multiline string.
std::string render_qr_terminal(const std::string& text);

// Renders an inline SVG QR code for Web UI display.
std::string render_qr_svg(const std::string& text, int border = 2);

} // namespace landrop
