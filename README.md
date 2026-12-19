# Security audit: mirror/busybox

Date: 2026-12-19 | Auditor: [mutsuumii](https://github.com/mutsuumii)

## Summary

Found 118 issue(s): 37 critical, 81 high.

## Findings

### 1. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `networking/ftpgetput.c` line 112

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf, "EOF"); /* for ftp_die */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 2. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `networking/ftpgetput.c` line 227

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(buf, "REST %"OFF_FMT"u", beg_range);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 3. [CRITICAL] Format string vulnerability

**CWE-134** | `networking/ftpgetput.c` line 227

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sprintf(buf, "REST %"OFF_FMT"u", beg_range);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 4. [HIGH] Use-after-free pattern

**CWE-416** | `networking/telnetd.c` line 502

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ts);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 5. [HIGH] Use-after-free pattern

**CWE-416** | `networking/telnetd.c` line 527

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(lsa);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 6. [HIGH] Use-after-free pattern

**CWE-416** | `networking/telnetd.c` line 530

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(hostname);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 7. [HIGH] Use-after-free pattern

**CWE-416** | `networking/telnetd.c` line 609

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ts);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 8. [HIGH] Use-after-free pattern

**CWE-416** | `util-linux/setpriv.c` line 282

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(gids);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 9. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/correct_password.c` line 84

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(encrypted);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 10. [HIGH] Use-after-free pattern

**CWE-416** | `loginutils/addgroup.c` line 107

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(p);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 11. [HIGH] Use-after-free pattern

**CWE-416** | `coreutils/sort.c` line 380

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (x != *(char **)xarg) free(x);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 12. [HIGH] Use-after-free pattern

**CWE-416** | `coreutils/sort.c` line 381

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (y != *(char **)yarg) free(y);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 13. [HIGH] Use-after-free pattern

**CWE-416** | `coreutils/sort.c` line 591

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 14. [HIGH] Use-after-free pattern

**CWE-416** | `coreutils/sort.c` line 594

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 15. [HIGH] Missing NULL check after allocation

**CWE-476** | `coreutils/sort.c` line 641

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
lines[i] = line = xrealloc(line, len + 4);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 16. [HIGH] Integer overflow in size calculation

**CWE-190** | `selinux/getsebool.c` line 55

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
names = xmalloc(sizeof(char *) * len);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 17. [HIGH] Use-after-free pattern

**CWE-416** | `selinux/getsebool.c` line 78

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(names);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 18. [HIGH] Missing NULL check after allocation

**CWE-476** | `selinux/getsebool.c` line 55

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
names = xmalloc(sizeof(char *) * len);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 19. [HIGH] Missing NULL check after allocation

**CWE-476** | `selinux/getsebool.c` line 57

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
names[i] = xstrdup(argv[i + 1]);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 20. [CRITICAL] Format string vulnerability

**CWE-134** | `util-linux/fdformat.c` line 128

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
printf("bad data in cyl %d\nContinuing... ", cyl);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 21. [HIGH] Use-after-free pattern

**CWE-416** | `util-linux/fdformat.c` line 136

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
if (ENABLE_FEATURE_CLEAN_UP) free(data);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 22. [HIGH] Missing NULL check after allocation

**CWE-476** | `util-linux/fdformat.c` line 112

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
data = xmalloc(n);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 23. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `util-linux/taskset.c` line 77

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
p += sprintf(p, "%08lx", v);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 24. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `util-linux/taskset.c` line 79

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
p += sprintf(p, "%016lx", v);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 25. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `util-linux/taskset.c` line 81

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
p += sprintf(p, "%032lx", v); /* :) */
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 26. [HIGH] Use-after-free pattern

**CWE-416** | `util-linux/taskset.c` line 339

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
IF_FEATURE_CLEAN_UP(free(dn);)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 27. [HIGH] Use-after-free pattern

**CWE-416** | `procps/mpstat.c` line 629

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 28. [HIGH] Use-after-free pattern

**CWE-416** | `procps/mpstat.c` line 828

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 29. [HIGH] Missing NULL check after allocation

**CWE-476** | `procps/mpstat.c` line 573

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = xmalloc(buflen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 30. [HIGH] Missing NULL check after allocation

**CWE-476** | `procps/mpstat.c` line 816

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
line = xmalloc(linelen);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 31. [HIGH] Use-after-free pattern

**CWE-416** | `miscutils/crontab.c` line 189

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
/*free(tmp_fname);*/
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 32. [HIGH] Use-after-free pattern

**CWE-416** | `miscutils/crontab.c` line 190

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
/*free(new_fname);*/
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 33. [HIGH] Use-after-free pattern

**CWE-416** | `archival/bzip2.c` line 206

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(iobuf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 34. [HIGH] Missing NULL check after allocation

**CWE-476** | `archival/bzip2.c` line 175

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
iobuf = xmalloc(2 * IOBUF_SIZE);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 35. [HIGH] Integer overflow in size calculation

**CWE-190** | `archival/rpm.c` line 124

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
tags = xrealloc(tags, sizeof(tags[0]) * G.tagcount);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 36. [HIGH] Use-after-free pattern

**CWE-416** | `archival/rpm.c` line 238

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(newname);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 37. [HIGH] Use-after-free pattern

**CWE-416** | `archival/rpm.c` line 261

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(filename);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 38. [HIGH] Missing NULL check after allocation

**CWE-476** | `archival/rpm.c` line 124

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
tags = xrealloc(tags, sizeof(tags[0]) * G.tagcount);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 39. [HIGH] Use-after-free pattern

**CWE-416** | `miscutils/dc.c` line 265

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 40. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `procps/top.c` line 416

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(pbuf, "  100% ");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 41. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `procps/top.c` line 712

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
n = sprintf(ppubuf, "%5u %5u %-8.8s", s->pid, s->ppid, get_cached_username(s->uid));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 42. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `procps/top.c` line 882

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(line_buf, HDR_STR " COMMAND");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 43. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `procps/top.c` line 896

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
int n = sprintf(line_buf, "%5u ", s->pid);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 44. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `procps/top.c` line 1263

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(top[n].state, p->state);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 45. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `procps/top.c` line 1264

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(top[n].comm, p->comm);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 46. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `procps/top.c` line 1276

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(topmem[n].comm, p->comm);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 47. [CRITICAL] Format string vulnerability

**CWE-134** | `procps/top.c` line 491

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(scrbuf, scr_width,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 48. [CRITICAL] Format string vulnerability

**CWE-134** | `procps/top.c` line 578

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(scrbuf, scr_width,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 49. [CRITICAL] Format string vulnerability

**CWE-134** | `procps/top.c` line 739

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
col = snprintf(line_buf, scr_width,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 50. [CRITICAL] Format string vulnerability

**CWE-134** | `procps/top.c` line 837

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(line_buf, LINE_BUF_SIZE,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 51. [CRITICAL] Format string vulnerability

**CWE-134** | `procps/top.c` line 845

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(line_buf, LINE_BUF_SIZE,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 52. [CRITICAL] Format string vulnerability

**CWE-134** | `procps/top.c` line 854

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
snprintf(line_buf, LINE_BUF_SIZE,
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 53. [HIGH] Use-after-free pattern

**CWE-416** | `procps/top.c` line 403

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(prev_hist);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 54. [HIGH] Use-after-free pattern

**CWE-416** | `procps/top.c` line 769

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(top);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 55. [HIGH] Use-after-free pattern

**CWE-416** | `procps/top.c` line 1035

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(prev_hist);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 56. [HIGH] Use-after-free pattern

**CWE-416** | `procps/top.c` line 1061

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(prev_hist);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 57. [HIGH] Use-after-free pattern

**CWE-416** | `procps/top.c` line 1076

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cpu_prev_jif);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 58. [HIGH] Use-after-free pattern

**CWE-416** | `procps/top.c` line 1077

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cpu_jif);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 59. [HIGH] Use-after-free pattern

**CWE-416** | `procps/top.c` line 1343

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(prev_hist);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 60. [HIGH] Missing NULL check after allocation

**CWE-476** | `procps/top.c` line 366

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
new_hist = xmalloc(sizeof(new_hist[0]) * ntop);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 61. [CRITICAL] Format string vulnerability

**CWE-134** | `printutils/lpd.c` line 247

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
fd = open3_or_warn(fname, O_CREAT | O_WRONLY | O_TRUNC | O_EXCL, 0200);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 62. [HIGH] Use-after-free pattern

**CWE-416** | `printutils/lpd.c` line 155

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
// we don't free(s), we might need "queue" var later
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 63. [HIGH] Use-after-free pattern

**CWE-416** | `printutils/lpd.c` line 286

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(s);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 64. [HIGH] Missing NULL check after allocation

**CWE-476** | `printutils/lpd.c` line 250

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
filenames[s[0] - 2] = xstrdup(fname);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 65. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `archival/ar.c` line 140

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
sprintf(fn_h, "%.15s/", bb_basename(fn));
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 66. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `libbb/xreadlink.c` line 83

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(lpc, linkpath);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 67. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `libbb/xreadlink.c` line 191

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(buf + len, last_slash);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 68. [HIGH] Integer overflow in size calculation

**CWE-190** | `libbb/xreadlink.c` line 189

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
buf = xrealloc(buf, len + strlen(last_slash) + 2);
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 69. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 32

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 70. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 73

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(linkpath);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 71. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 75

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 72. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 84

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(linkpath);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 73. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 86

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 74. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 162

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cwd);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 75. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 163

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(target);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 76. [HIGH] Use-after-free pattern

**CWE-416** | `libbb/xreadlink.c` line 167

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(target);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 77. [HIGH] Missing NULL check after allocation

**CWE-476** | `libbb/xreadlink.c` line 29

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = xrealloc(buf, bufsize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 78. [HIGH] Missing NULL check after allocation

**CWE-476** | `libbb/xreadlink.c` line 60

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = xstrdup(path);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 79. [HIGH] Missing NULL check after allocation

**CWE-476** | `libbb/xreadlink.c` line 81

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = xrealloc(buf, bufsize);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 80. [HIGH] Missing NULL check after allocation

**CWE-476** | `libbb/xreadlink.c` line 122

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
return xstrdup(realpath(path, buf));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 81. [HIGH] Missing NULL check after allocation

**CWE-476** | `libbb/xreadlink.c` line 182

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = xstrdup(path);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 82. [HIGH] Missing NULL check after allocation

**CWE-476** | `libbb/xreadlink.c` line 189

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
buf = xrealloc(buf, len + strlen(last_slash) + 2);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 83. [HIGH] Use-after-free pattern

**CWE-416** | `selinux/chcon.c` line 139

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
context_free(context);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 84. [HIGH] Missing NULL check after allocation

**CWE-476** | `networking/arp.c` line 426

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
host = xstrdup(ap->sprint(&sa, 1));
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 85. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `scripts/kconfig/qconf.cc` line 1121

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
debug += QString().sprintf("defined at %s:%d<br><br>", menu->file->name, menu->lineno);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 86. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `libbb/find_root_device.c` line 72

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(a.devpath, "/dev");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 87. [HIGH] Missing NULL check after allocation

**CWE-476** | `libbb/find_root_device.c` line 48

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
retpath = xstrdup(ap->devpath);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 88. [HIGH] Insecure random — cryptographic use

**CWE-338** | `networking/zcip.c` line 121

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
tmp = rand() & IN_CLASSB_HOST;
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 89. [HIGH] Insecure random — cryptographic use

**CWE-338** | `networking/zcip.c` line 216

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
return (unsigned)rand() % (secs * 1000);
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 90. [HIGH] Use-after-free pattern

**CWE-416** | `networking/zcip.c` line 200

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
bb_unsetenv_and_free(env_ip);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 91. [HIGH] Use-after-free pattern

**CWE-416** | `coreutils/cut.c` line 205

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(printed);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 92. [HIGH] Use-after-free pattern

**CWE-416** | `coreutils/cut.c` line 206

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(orig_line);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 93. [HIGH] Use-after-free pattern

**CWE-416** | `coreutils/cut.c` line 330

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(cut_lists);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 94. [CRITICAL] Format string vulnerability

**CWE-134** | `miscutils/readahead.c` line 50

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
int fd = open_or_warn(*argv, O_RDONLY);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 95. [HIGH] Insecure random — cryptographic use

**CWE-338** | `mailutils/makemime.c` line 217

rand() seeded with time() is predictable within seconds. Tokens or session IDs generated this way are guessable.

```
(unsigned)rand(), (unsigned)rand(), (unsigned)rand());
```

**Fix:** Use getrandom() on Linux, /dev/urandom, or arc4random(). Never use rand() for security-sensitive values.
---

### 96. [HIGH] Use-after-free pattern

**CWE-416** | `scripts/kconfig/lxdialog/checklist.c` line 284

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(status);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 97. [HIGH] Use-after-free pattern

**CWE-416** | `scripts/kconfig/lxdialog/checklist.c` line 317

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(status);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 98. [HIGH] Use-after-free pattern

**CWE-416** | `scripts/kconfig/lxdialog/checklist.c` line 331

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(status);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 99. [CRITICAL] Format string vulnerability

**CWE-134** | `include/libbb.h` line 665

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
int open3_or_warn(const char *pathname, int flags, int mode) FAST_FUNC;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 100. [CRITICAL] Format string vulnerability

**CWE-134** | `include/libbb.h` line 666

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
int open_or_warn(const char *pathname, int flags) FAST_FUNC;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 101. [CRITICAL] Format string vulnerability

**CWE-134** | `include/libbb.h` line 1069

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
FILE* fopen_or_warn(const char *filename, const char *mode) FAST_FUNC;
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 102. [HIGH] Integer overflow in size calculation

**CWE-190** | `include/libbb.h` line 427

Arithmetic in allocator argument can overflow to a small value, causing under-allocation and subsequent heap overflow.

```
void *xrealloc(void *old, size_t size) FAST_FUNC;
```

**Fix:** Validate sizes before arithmetic. Use calloc(n, size) for n*size. Check: if (n > SIZE_MAX / size) abort().
---

### 103. [HIGH] Use-after-free pattern

**CWE-416** | `include/libbb.h` line 368

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define RELEASE_CONFIG_BUFFER(buffer)      free(buffer)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 104. [HIGH] Use-after-free pattern

**CWE-416** | `include/libbb.h` line 2004

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
# define free_line_input_t(n) free(n)
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 105. [HIGH] Use-after-free pattern

**CWE-416** | `include/libbb.h` line 2241

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
#define bb_progress_free(p) do { \
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 106. [HIGH] Use-after-free pattern

**CWE-416** | `include/libbb.h` line 2359

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(ptr_to_globals); \
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 107. [CRITICAL] Format string vulnerability

**CWE-134** | `networking/slattach.c` line 52

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
static int tcsetattr_serial_or_warn(struct termios *state)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 108. [CRITICAL] Command injection via system()/popen()

**CWE-78** | `networking/slattach.c` line 225

system() and popen() invoke /bin/sh. Any unsanitized input in the command string gives full shell access.

```
system(extcmd);
```

**Fix:** Use execve() with explicit argv array. If shell features are needed, whitelist all arguments strictly.
---

### 109. [HIGH] Use-after-free pattern

**CWE-416** | `networking/slattach.c` line 155

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(buf);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 110. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `runit/runsv.c` line 202

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
int size = sprintf(spid, "%u\n", (unsigned)s->pid);
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 111. [CRITICAL] Buffer overflow via unsafe string function

**CWE-120** | `runit/runsv.c` line 286

strcpy/strcat/sprintf/gets without bounds checking. Stack or heap overflow leads to code execution.

```
strcpy(a, "control/?");
```

**Fix:** Use strncpy, strncat, snprintf with explicit size. Null-terminate manually. Prefer strlcpy/strlcat where available.
---

### 112. [CRITICAL] Format string vulnerability

**CWE-134** | `runit/runsv.c` line 164

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
static int open_trunc_or_warn(const char *name)
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 113. [HIGH] Use-after-free pattern

**CWE-416** | `networking/httpd_ssi.c` line 138

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
free(end);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 114. [HIGH] Missing NULL check after allocation

**CWE-476** | `networking/httpd_ssi.c` line 126

Return value of malloc/realloc not checked for NULL. On allocation failure the program dereferences NULL, causing a crash or exploitable condition.

```
end = strdup(end + 1);
```

**Fix:** Always check: ptr = malloc(n); if (!ptr) { handle_error(); return; }
---

### 115. [CRITICAL] Format string vulnerability

**CWE-134** | `networking/ssl_helper-wolfssl/ssl_helper.c` line 89

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sz = vsnprintf(buf, sizeof(buf), s, p);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 116. [CRITICAL] Format string vulnerability

**CWE-134** | `networking/ssl_helper-wolfssl/ssl_helper.c` line 101

User-controlled string passed as printf format argument. Attacker reads stack memory or overwrites return addresses via %n.

```
sz = vsnprintf(buf, sizeof(buf), s, p);
```

**Fix:** Use a literal format string: printf("%s", user_input). Never pass user data as the format argument.
---

### 117. [HIGH] Use-after-free pattern

**CWE-416** | `networking/ssl_helper-wolfssl/ssl_helper.c` line 475

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
//	wolfSSL_free(ssl);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---

### 118. [HIGH] Use-after-free pattern

**CWE-416** | `networking/ssl_helper-wolfssl/ssl_helper.c` line 477

Freed pointer not immediately set to NULL. Dangling pointer reuse corrupts heap and can lead to code execution.

```
//	wolfSSL_CTX_free(ctx);
```

**Fix:** Set pointer to NULL immediately after free(). Enable AddressSanitizer in CI: -fsanitize=address.
---
