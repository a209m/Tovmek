# Charm VHS demo script for tovmek (~25s)
# Run from repo root: vhs docs/demo.tape

Output assets/demo.gif

Require tovmek
Require git
Require bash

Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 680
Set Padding 16
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

Hide
Type "bash docs/demo_setup.sh /tmp/tovmek-demo > /dev/null && cd /tmp/tovmek-demo && clear"
Enter
Sleep 1s
Show

Type "tovmek --timings"
Enter
Sleep 5s

Type "tovmek --format prompt"
Enter
Sleep 5s

Type "tovmek tui"
Enter
Sleep 2s
Down
Sleep 700ms
Down
Sleep 700ms
Tab
Sleep 1.2s
Type "n"
Sleep 1.2s
Type "n"
Sleep 1.2s
Type "?"
Sleep 2.5s
Escape
Sleep 800ms
Type "q"
Sleep 1s

Hide
Type "cd - > /dev/null && rm -rf /tmp/tovmek-demo"
Enter
Sleep 500ms
