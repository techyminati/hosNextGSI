#pragma once
#include "canvas.hpp"

// What the shell's windows share: colours, fonts, sizes, and words.
namespace ui {

// These are the app's theme, dark or light. The registry has it, also for a shell that is started again without the app.
extern COLORREF kBar, kPanel, kBorder, kHover, kActive, kField, kText, kFaint, kAccent, kAlert;
constexpr wchar_t kKey[] = L"Software\\PocketNT\\Shell";  // what the shell keeps, of the user's
void keep_theme(const wchar_t *name);
void load_theme();

void init();
int px(int v);  // from 96 dots an inch to the screen's
HFONT font(int size = 12, bool bold = false);
HFONT symbols(int size);

// The words come from Windows' own files, in the language the image has.
enum class Word {
    Start, SearchHint, Run, FileExplorer, TaskManager, ShowDesktop, Notifications, NoNotifications, Pinned, Apps,
    Pin, Unpin, NoMatch, ShutDown, Restart, Power, TaskView, ToDesktop, AppMenu, Count
};
const wchar_t *word(Word w);

// A floating window without a frame, hidden at first; what it shows comes from a Canvas.
HWND popup(const wchar_t *cls, WNDPROC proc, DWORD more_ex = 0);
RECT work_area();

// Opens a file, a folder or a program, without waiting for it.
void open(const wchar_t *file, const wchar_t *args = nullptr);
void run_dialog(HWND owner);
bool to_android(const wchar_t *verb, const wchar_t *what);  // open or share a file there, or show the app's menu
void end_session(bool restart);  // asks the programs first

}
