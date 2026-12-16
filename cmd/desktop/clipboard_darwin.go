package main

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework AppKit -framework UniformTypeIdentifiers
#import <AppKit/AppKit.h>
#include <stdlib.h>
#include <string.h>

static char *copiedPath(void) {
    @autoreleasepool {
        NSPasteboard *board = [NSPasteboard generalPasteboard];
        NSArray<NSURL *> *files = [board readObjectsForClasses:@[[NSURL class]]
            options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}];
        if (files.count > 1) return NULL;
        NSString *path = files.count ? files[0].path : [board stringForType:NSPasteboardTypeString];
        return [path hasPrefix:@"/"] ? strdup(path.UTF8String) : NULL;
    }
}
*/
import "C"
import "unsafe"

// при обычном копировании из Finder в буфере лежит ссылка на файл
func (*Dialogs) CopiedPath() string {
	path := C.copiedPath()
	if path == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(path))
	return C.GoString(path)
}
