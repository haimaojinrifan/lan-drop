function(embed_asset VAR_NAME INPUT_PATH OUT_VAR)
    file(READ "${INPUT_PATH}" HEX_CONTENT HEX)
    string(LENGTH "${HEX_CONTENT}" HEX_LEN)
    math(EXPR BYTE_LEN "${HEX_LEN} / 2")
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," C_BYTES "${HEX_CONTENT}")
    set(${OUT_VAR}
        "inline constexpr unsigned char ${VAR_NAME}_data[] = {${C_BYTES}0x00};\ninline constexpr std::size_t ${VAR_NAME}_size = ${BYTE_LEN};\n"
        PARENT_SCOPE
    )
endfunction()

embed_asset(WEB_INDEX_HTML "${WEB_DIR}/index.html" ASSET_HTML)
embed_asset(WEB_STYLE_CSS "${WEB_DIR}/style.css" ASSET_CSS)
embed_asset(WEB_APP_JS "${WEB_DIR}/app.js" ASSET_JS)

set(HEADER_CONTENT
"#pragma once
#include <cstddef>
#include <string_view>

namespace landrop::assets {

${ASSET_HTML}
${ASSET_CSS}
${ASSET_JS}

inline std::string_view index_html() {
    return std::string_view(reinterpret_cast<const char*>(WEB_INDEX_HTML_data), WEB_INDEX_HTML_size);
}

inline std::string_view style_css() {
    return std::string_view(reinterpret_cast<const char*>(WEB_STYLE_CSS_data), WEB_STYLE_CSS_size);
}

inline std::string_view app_js() {
    return std::string_view(reinterpret_cast<const char*>(WEB_APP_JS_data), WEB_APP_JS_size);
}

} // namespace landrop::assets
"
)

file(WRITE "${OUT_FILE}" "${HEADER_CONTENT}")
