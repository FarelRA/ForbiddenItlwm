"""Exercise the production country mailbox with sanitizers."""
from pathlib import Path
import subprocess
import tempfile
root = Path(__file__).resolve().parents[1]
source = (root / "itlwm/hal_iwx/ItlIwx.cpp").read_text()
start = source.index("void itlMccNoteMacOSCountry(")
end = source.index("\nstatic bool mccProbe;", start)
body = source[start:end]
with tempfile.TemporaryDirectory() as directory:
    cpp = Path(directory) / "mailbox.cpp"
    cpp.write_text("#include <cstdint>\n#include <cassert>\nstatic uint32_t mccHostCountry;\n" + body + """
int main() {
    itlMccNoteMacOSCountry("IT");
    assert(mccHostCountry == 0x4954);
    itlMccNoteMacOSCountry(nullptr);
    assert(mccHostCountry == 0x4954);
    for (unsigned a = 0; a < 256; ++a) {
        for (unsigned b = 0; b < 256; ++b) {
            const char input[2] = {char(a), char(b)};
            itlMccNoteMacOSCountry(input);
            const bool valid = a >= 'A' && a <= 'Z' && b >= 'A' && b <= 'Z' &&
                !(a == 'Z' && b == 'Z') && !(a == 'X' && b == 'X');
            assert(mccHostCountry == (valid ? (a << 8) | b : 0));
        }
    }
}
""")
    binary = Path(directory) / "mailbox"
    subprocess.run(["xcrun", "clang++", "-std=c++17", "-fsanitize=address,undefined",
                    str(cpp), "-o", str(binary)], check=True)
    subprocess.run([str(binary)], check=True)
print("production mailbox: 65,536 input pairs passed")
