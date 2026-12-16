; vpad.asm — the violation landing pad and the hook arena.
; both live inside our own .text (link-order segment .text$00), so every
; executable byte we add is file-backed image memory: a memory scanner
; that looks for anonymous executable pages finds none of ours.

OPTION DOTNAME
.text$00 SEGMENT ALIGN(16) 'CODE'
PUBLIC g_ViolationPad
g_ViolationPad DB 13D00h DUP (0)
PUBLIC g_HookArena
ALIGN 16
g_HookArena DB 2000h DUP (0)
.text$00 ENDS
END
