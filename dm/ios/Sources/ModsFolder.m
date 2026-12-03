// See ModsFolder.h.

#import "ModsFolder.h"

static NSString *const kModsFolder = @"modsFolderBookmark";

// The URL whose scope is open: the game reads mod files all session, so keep access until the folder changes or
// the process exits.
static NSURL *opened = nil;

static void close_scope(void) {
    [opened stopAccessingSecurityScopedResource];
    opened = nil;
}

NSString *dm_mods_folder_path(BOOL *stale) {
    if (stale) *stale = NO;
    NSData *bookmark = [NSUserDefaults.standardUserDefaults dataForKey:kModsFolder];
    if (bookmark.length == 0) { close_scope(); return nil; }
    BOOL isStale = NO;
    NSError *error = nil;
    NSURL *url = [NSURL URLByResolvingBookmarkData:bookmark options:0 relativeToURL:nil bookmarkDataIsStale:&isStale error:&error];
    if (!url) {
        close_scope();
        fprintf(stderr, "boot: the picked mods folder bookmark does not resolve (%s)\n", error.localizedDescription.UTF8String ?: "no reason given");
        if (stale) *stale = YES;
        return nil;
    }
    if (opened && ![opened.path isEqualToString:url.path]) close_scope();
    if (!opened) {
        if (![url startAccessingSecurityScopedResource]) {
            fprintf(stderr, "boot: could not open access to the picked mods folder (%s)\n", url.path.UTF8String ?: "?");
            if (stale) *stale = YES;
            return nil;
        }
        opened = url;
    }
    if (isStale) {
        // Written with the scope open (CloudSaves.m, fresh_bookmark): one written without it resolves to nothing next launch.
        NSData *again = [url bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
        if (again) [NSUserDefaults.standardUserDefaults setObject:again forKey:kModsFolder];
        if (stale) *stale = YES;
    }
    return url.path;
}

BOOL dm_store_mods_folder(NSURL *url) {
    BOOL scoped = [url startAccessingSecurityScopedResource];
    NSData *bookmark = [url bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:nil];
    if (scoped) [url stopAccessingSecurityScopedResource];
    NSError *error = nil;
    NSURL *back = bookmark ? [NSURL URLByResolvingBookmarkData:bookmark options:0 relativeToURL:nil bookmarkDataIsStale:nil error:&error] : nil;
    if (!back) {
        fprintf(stderr, "[RED] could not bookmark the mods folder %s: %s\n", url.path.UTF8String ?: "?",
                error.localizedDescription.UTF8String ?: (bookmark ? "the bookmark does not resolve again" : "no bookmark data"));
        return NO;
    }
    [NSUserDefaults.standardUserDefaults setObject:bookmark forKey:kModsFolder];
    close_scope();
    fprintf(stderr, "launcher: mods folder set to %s\n", url.path.UTF8String ?: "?");
    return YES;
}

void dm_clear_mods_folder(void) {
    [NSUserDefaults.standardUserDefaults removeObjectForKey:kModsFolder];
    close_scope();
}

static BOOL is_dir(NSString *p) {
    BOOL d = NO;
    return [NSFileManager.defaultManager fileExistsAtPath:p isDirectory:&d] && d;
}

// The RomFS folders of the mods in `folder`: its own romfs/ when it is one mod's folder, else each <name>/romfs/ in name order.
static NSArray<NSString *> *mod_romfs(NSString *folder) {
    NSString *own = [folder stringByAppendingPathComponent:@"romfs"];
    if (is_dir(own)) return @[own];
    NSMutableArray *out = [NSMutableArray array];
    NSArray *names = [[NSFileManager.defaultManager contentsOfDirectoryAtPath:folder error:nil] sortedArrayUsingSelector:@selector(localizedStandardCompare:)];
    for (NSString *n in names) {
        if ([n hasPrefix:@"."]) continue;
        NSString *r = [[folder stringByAppendingPathComponent:n] stringByAppendingPathComponent:@"romfs"];
        if (is_dir(r)) [out addObject:r];
    }
    return out;
}

NSArray<NSString *> *dm_mods_folder_mods(void) {
    NSString *folder = dm_mods_folder_path(NULL);
    if (!folder.length) return @[];
    NSMutableArray *names = [NSMutableArray array];
    for (NSString *r in mod_romfs(folder)) [names addObject:r.stringByDeletingLastPathComponent.lastPathComponent];
    return names;
}

void dm_mods_env(void) {
    static NSString *added;   // the part of DM_ROMFS_OVERLAY this set, so a second Play replaces it
    const char *cur = getenv("DM_ROMFS_OVERLAY");
    NSString *base = cur ? @(cur) : @"";
    if (added.length && [base hasSuffix:added]) base = [base substringToIndex:base.length - added.length];
    if ([base hasSuffix:@":"]) base = [base substringToIndex:base.length - 1];
    BOOL stale = NO;
    NSString *folder = dm_mods_folder_path(&stale);
    if (stale && !folder) fprintf(stderr, "boot: the mods folder needs to be chosen again; no mods\n");
    NSArray *roots = folder.length ? mod_romfs(folder) : @[];
    NSString *mine = [roots componentsJoinedByString:@":"];
    NSString *all = base.length && mine.length ? [NSString stringWithFormat:@"%@:%@", base, mine] : base.length ? base : mine;
    if (all.length) setenv("DM_ROMFS_OVERLAY", all.fileSystemRepresentation, 1); else unsetenv("DM_ROMFS_OVERLAY");
    added = mine.length ? [@":" stringByAppendingString:mine] : nil;
    if (!base.length && mine.length) added = mine;
    if (folder.length) {
        NSMutableArray *names = [NSMutableArray array];
        for (NSString *r in roots) [names addObject:r.stringByDeletingLastPathComponent.lastPathComponent];
        fprintf(stderr, "boot: mods from %s: %lu (%s)\n", folder.fileSystemRepresentation, (unsigned long)roots.count,
                roots.count ? [names componentsJoinedByString:@", "].UTF8String : "none found: no <name>/romfs folders");
    }
}
