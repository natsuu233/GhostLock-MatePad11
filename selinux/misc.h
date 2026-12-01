#pragma once
#include "const.h"
void notify_child(ShareMem* sh, int cmd);
void clean_child(pid_t child_pid, unsigned long child_task, ShareMem *sh);
void usage_fix();//若跳过引用计数修复，可能导致多次退出root shell内核崩溃