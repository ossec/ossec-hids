/* Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is a free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef __FTS_H
#define __FTS_H

#include "eventinfo.h"

/* FTS queues */
#ifdef TESTRULE
#define FTS_QUEUE "queue/fts/fts-queue"
#define IG_QUEUE  "queue/fts/ig-queue"
#else
#ifndef FTS_QUEUE
#define FTS_QUEUE "/queue/fts/fts-queue"
#endif
#ifndef IG_QUEUE
#define IG_QUEUE  "/queue/fts/ig-queue"
#endif
#endif

int FTS_Init(void);
void AddtoIGnore(Eventinfo *lf);
int IGnore(Eventinfo *lf);
int FTS(Eventinfo *lf);

/* Disk I/O under fts_write_lock (separate from in-memory fts_mutex). */
void FTS_Fprintf(char *_line);
void FTS_Flush(void);

#endif /* __FTS_H */
