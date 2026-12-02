# VHS script for the README GIF: https://github.com/charmbracelet/vhs
# Run from the repository root after `make build`: vhs demo/vetkit.tape
# CI records it too: the demo-gif workflow uploads the GIF as an artifact.
Output demo/out/vetkit.gif

Require vetkit

Set Shell "bash"
Set FontSize 15
Set Width 1300
Set Height 900
Set Padding 20
Set TypingSpeed 40ms
Set Theme "Dracula"

Hide
Type "export PATH=$PWD/bin:$PATH HOME=$(mktemp -d) && clear"
Enter
Show

Type "vetkit demo"
Sleep 500ms
Enter
Sleep 6s
Type "# invisible instructions, credential theft, persistence: caught before they run."
Sleep 4s
