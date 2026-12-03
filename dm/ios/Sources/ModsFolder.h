// Mods folder on the iPhone: a folder the player picked in the launcher (Launcher.swift) that holds RomFS mods
// as Peanuts, Eden and Atmosphère keep them, <mods>/<name>/romfs/, or one mod's own folder (<mod>/romfs/).
// Remembered as a bookmark like the cloud-save folder (CloudSaves.h), so a synced folder (Syncthing) outside the
// app's sandbox is read in place. At Play every mod in it goes into DM_ROMFS_OVERLAY (hle_fs.c), in name order,
// after any overlay an env file or a code variant set. Code mods (exefs/) are not run on iOS.

#import <Foundation/Foundation.h>

/// The picked folder, or nil when there is none or access could not be opened. `stale` (optional) is set when
/// the bookmark needs a refresh or the folder could not be opened.
NSString *dm_mods_folder_path(BOOL *stale);

/// Store a bookmark for the folder the player just picked. Returns NO when the system refuses to make one.
BOOL dm_store_mods_folder(NSURL *url);

/// Forget it: no mods.
void dm_clear_mods_folder(void);

/// The mods the picked folder holds, in the order they are searched (each one's folder name).
NSArray<NSString *> *dm_mods_folder_mods(void);

/// Adds the picked folder's mods to DM_ROMFS_OVERLAY before the game mounts its RomFS (front_ios.m, at Play),
/// the folder's security scope held for the session. Calling it again replaces the mods it added.
void dm_mods_env(void);
