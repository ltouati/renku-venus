/* SPDX-License-Identifier: MIT */
#ifndef _UTIL_LIST_SHIM_H_
#define _UTIL_LIST_SHIM_H_
#include <stddef.h>
struct list_head { struct list_head *prev, *next; };
static inline void list_inithead(struct list_head *item) { item->prev = item; item->next = item; }
static inline void list_addtail(struct list_head *item, struct list_head *list) {
	item->prev = list->prev; item->next = list; list->prev->next = item; list->prev = item;
}
static inline void list_del(struct list_head *item) {
	item->prev->next = item->next; item->next->prev = item->prev;
	item->prev = item; item->next = item;
}
#define list_for_each_entry(type, pos, head, member) \
	for (type *pos = (type *)((char *)(head)->next - offsetof(type, member)); \
	     &pos->member != (head); \
	     pos = (type *)((char *)pos->member.next - offsetof(type, member)))
#endif
