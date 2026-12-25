/*
 * Tiny command-line tool to find the foreground window and send it
 * PuTTY's IDM_COPYALL command, as a test that the disablement option
 * works.
 */

#include <windows.h>
#include <stdio.h>

#define IDM_COPYALL 0x0170

int main(void)
{
    printf("Activate the target window. Will fire in 3 seconds...\n");
    /* Give me time to activate the window under test */
    Sleep(3000);
    HWND hwnd = GetForegroundWindow();
    printf("Sending IDM_COPYALL to %llx\n", (unsigned long long)hwnd);
    SendMessage(hwnd, WM_SYSCOMMAND, IDM_COPYALL, 0);
}
