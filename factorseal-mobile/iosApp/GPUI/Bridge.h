#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool (*_Nonnull copyText)(const uint8_t *_Nonnull text, size_t length, uint64_t seconds);
    void (*_Nonnull clearClipboard)(void);
    bool (*_Nonnull openWebsite)(const uint8_t *_Nonnull text, size_t length);
    void (*_Nonnull scan)(void);
    void (*_Nonnull pickFile)(void);
    bool (*_Nonnull saveFile)(const uint8_t *_Nonnull name, size_t nameLength,
                              const uint8_t *_Nonnull data, size_t length);
    void (*_Nonnull cancelRequests)(void);
    bool (*_Nonnull biometricAvailable)(void);
    void (*_Nonnull holdFeedback)(void);
} GPUIHost;

void factorseal_gpui_run(const char *_Nonnull directory, const char *_Nonnull deviceName, GPUIHost host);
void factorseal_gpui_foreground(void);
void factorseal_gpui_lock(void);
void factorseal_gpui_background(void);
bool factorseal_gpui_locked_frame_ready(void);
void factorseal_gpui_scanned(const uint8_t *_Nullable text, size_t length);
void factorseal_gpui_file_picked(const uint8_t *_Nullable bytes, size_t length);
void factorseal_gpui_file_cancelled(void);
void factorseal_gpui_file_saved(void);
