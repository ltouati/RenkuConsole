// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#include <Message.h>
#include <MimeType.h>
#include <String.h>
#include <stdio.h>

int main() {
    // Register Console as preferred app for Haiku crash reports (.report) ONLY,
    // without BApplication (BMimeType talks directly to registrar during early boot
    // or headless package activation) and without clobbering user preferences.
    BMimeType mime("text/x-debug-report");
    if (mime.InitCheck() != B_OK)
        return 1;

    if (!mime.IsInstalled()) {
        if (mime.Install() != B_OK)
            return 1;
        (void)mime.SetShortDescription("Crash Report");
        (void)mime.SetLongDescription("Haiku / RenkuOS Debug Crash Report");
    }

    BMessage existingExts;
    const char* extStr = NULL;
    if (mime.GetFileExtensions(&existingExts) != B_OK
        || existingExts.FindString("extensions", &extStr) != B_OK) {
        BMessage exts;
        if (exts.AddString("extensions", "report") == B_OK)
            (void)mime.SetFileExtensions(&exts);
    }

    BString existingRule;
    if (mime.GetSnifferRule(&existingRule) != B_OK || existingRule.Length() == 0) {
        (void)mime.SetSnifferRule("0.60 (\"Debug information for team \")");
    }

    char currentPreferred[B_MIME_TYPE_LENGTH] = { 0 };
    if (mime.GetPreferredApp(currentPreferred) != B_OK || currentPreferred[0] == '\0') {
        if (mime.SetPreferredApp("application/x-vnd.RenkuOS-Console") != B_OK)
            return 1;
        printf("[OK] Registered Console as preferred app for text/x-debug-report (.report)\n");
    }
    return 0;
}
