#include "shell_activation.h"
#include <string.h>
static SHELL_NONNULL(1, 2) bool append(shell_act_bytes_t *b, const char *s,
                                       unsigned n) {
  if (n > SHELL_ACT_BYTES - b->length)
    return false;
  memcpy(b->bytes + b->length, s, n);
  b->length += n;
  return true;
}
static SHELL_NONNULL(1, 2, 4) shell_dep_error_t
    escape(shell_act_bytes_t *b, const char *s, unsigned length, unsigned *at,
           bool operand) {
  unsigned i = *at;
  if (++i == length)
    return SHELL_DEP_EUNMODELED;
  if ((s[i] >= '0' && s[i] <= '7') || s[i] == 'x') {
    unsigned radix = s[i] == 'x' ? 16 : 8, limit = radix == 16 ? 2 : 3;
    unsigned j = i +
                 (radix == 16 || (operand && s[i] == '0' && i + 1 < length &&
                                  s[i + 1] >= '0' && s[i + 1] <= '7')),
             start = j, value = 0;
    while (j < length && j - start < limit) {
      unsigned char c = (unsigned char)s[j];
      unsigned digit = c >= '0' && c <= '9'   ? c - '0'
                       : c >= 'a' && c <= 'f' ? c - 'a' + 10
                       : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                              : 16;
      if (digit >= radix)
        break;
      value = value * radix + digit;
      ++j;
    }
    if (j == start)
      return SHELL_DEP_EUNMODELED;
    char byte = (char)(value & 255u);
    if (!append(b, &byte, 1))
      return SHELL_DEP_ETRUNC;
    *at = j - 1;
    return SHELL_DEP_OK;
  }
  const char *names = "abefnrtv\\", *hit = strchr(names, s[i]);
  if (!hit)
    return SHELL_DEP_EUNMODELED;
  if (!append(b, &"\a\b\033\f\n\r\t\v\\"[hit - names], 1))
    return SHELL_DEP_ETRUNC;
  *at = i;
  return SHELL_DEP_OK;
}
static SHELL_NONNULL(1, 3, 4) bool amount(const char *s, unsigned n,
                                          unsigned *i, unsigned *result) {
  unsigned value = 0;
  while (*i < n && s[*i] >= '0' && s[*i] <= '9') {
    value = value * 10u + (unsigned)(s[(*i)++] - '0');
    if (value > 65536)
      return false;
  }
  *result = value;
  return *i < n;
}
static SHELL_NONNULL(1, 3, 4, 5, 7,
                     8) bool control(const char *s, unsigned n, unsigned *i,
                                     unsigned *result, const char *bank,
                                     shell_act_args_t args, unsigned *next,
                                     unsigned *missing, bool *left) {
  if (*i == n || s[*i] != '*')
    return amount(s, n, i, result);
  if (++*i == n)
    return false;
  if (*next == args.count) {
    ++*missing;
    *result = 0;
    return true;
  }
  shell_source_span_t a = args.fields[(*next)++];
  bool negative = a.length && bank[a.start] == '-';
  if (negative) {
    a.start++;
    a.length--;
  }
  if (!a.length || (a.length > 1 && bank[a.start] == '0'))
    return false;
  unsigned v = 0;
  for (unsigned j = 0; j < a.length; ++j) {
    char c = bank[a.start + j];
    if (c < '0' || c > '9')
      return false;
    v = v * 10u + (unsigned)(c - '0');
    if (v > 65536)
      return false;
  }
  if (negative && v) {
    if (left)
      *left = true;
    else
      v = 65536;
  }
  *result = v;
  return true;
}
static SHELL_NONNULL(1, 3) shell_dep_error_t
    number(const char *s, unsigned n, shell_act_bytes_t *out, char spec) {
  bool negative = n && s[0] == '-';
  unsigned j = negative || (n && s[0] == '+');
  if (negative && spec != 'd' && spec != 'i')
    return SHELL_DEP_EUNMODELED;
  unsigned radix = 10;
  if (j < n && s[j] == '0') {
    radix = 8;
    if (n - j >= 2 && (s[j + 1] == 'x' || s[j + 1] == 'X')) {
      j += 2;
      radix = 16;
    }
  }
  if (n && j == n)
    return SHELL_DEP_EUNMODELED;
  unsigned value = 0;
  for (; j < n; ++j) {
    char c = s[j];
    unsigned d = c >= '0' && c <= '9'   ? c - '0'
                 : c >= 'a' && c <= 'f' ? c - 'a' + 10
                 : c >= 'A' && c <= 'F' ? c - 'A' + 10
                                        : 16;
    if (d >= radix)
      return SHELL_DEP_EUNMODELED;
    if (value > (2147483647u - d) / radix)
      return SHELL_DEP_EUNMODELED;
    value = value * radix + d;
  }
  char buf[34];
  unsigned at = sizeof buf;
  do {
    unsigned base = spec == 'o' ? 8 : (spec == 'x' || spec == 'X') ? 16 : 10;
    buf[--at] =
        (spec == 'X' ? "0123456789ABCDEF" : "0123456789abcdef")[value % base];
    value /= base;
  } while (value);
  if (negative && at < sizeof buf && buf[at] != '0' &&
      (spec == 'd' || spec == 'i'))
    buf[--at] = '-';
  return append(out, buf + at, sizeof buf - at) ? SHELL_DEP_OK
                                                : SHELL_DEP_ETRUNC;
}
shell_dep_error_t shell_act_format(const char *bank, size_t size,
                                   shell_act_args_t args,
                                   shell_act_bytes_t *out) {
  if (args.count > SHELL_ACT_ARGS || size > 65536u)
    return SHELL_DEP_ETRUNC;
  if (!args.count)
    return SHELL_DEP_EUNMODELED;
  for (unsigned i = 0; i < args.count; i++) {
    shell_source_span_t a = args.fields[i];
    if (a.start > size || a.length > size - a.start ||
        memchr(bank + a.start, 0, a.length))
      return SHELL_DEP_EUNMODELED;
  }
  shell_source_span_t fmt = args.fields[0];
  const char *s = bank + fmt.start;
  shell_act_bytes_t b = {0};
  unsigned next = 1, begin;
  do {
    begin = next;
    ++b.cycles;
    for (unsigned i = 0; i < fmt.length; i++) {
      if (s[i] == '\\') {
        shell_dep_error_t err = escape(&b, s, fmt.length, &i, false);
        if (err)
          return err;
        continue;
      }
      if (s[i] != '%') {
        if (!append(&b, s + i, 1))
          return SHELL_DEP_ETRUNC;
        continue;
      }
      if (++i == fmt.length)
        return SHELL_DEP_EUNMODELED;
      if (s[i] == '%') {
        if (!append(&b, "%", 1))
          return SHELL_DEP_ETRUNC;
        continue;
      }
      if (strchr("diuoxX", s[i])) {
        shell_source_span_t x = {0};
        if (next == args.count)
          ++b.missing;
        else {
          x = args.fields[next++];
          if (!x.length)
            b.status = 1;
        }
        shell_dep_error_t e = number(bank + x.start, x.length, &b, s[i]);
        if (e)
          return e;
        continue;
      }
      if (s[i] == 'c') {
        char ch = 0;
        if (next < args.count) {
          shell_source_span_t x = args.fields[next++];
          if (x.length)
            ch = bank[x.start];
        } else
          b.missing++;
        if (!append(&b, &ch, 1))
          return SHELL_DEP_ETRUNC;
        continue;
      }
      bool left = s[i] == '-';
      bool star =
          s[i] == '*' || (left && i + 1 < fmt.length && s[i + 1] == '*');
      if (left)
        ++i;
      unsigned width;
      if (!control(s, fmt.length, &i, &width, bank, args, &next, &b.missing,
                   &left) ||
          ((width || left || star) && s[i] != 's' && s[i] != '.'))
        return SHELL_DEP_EUNMODELED;
      unsigned precision = 65536;
      if (s[i] == '.') {
        ++i;
        if (!control(s, fmt.length, &i, &precision, bank, args, &next,
                     &b.missing, NULL) ||
            s[i] != 's')
          return SHELL_DEP_EUNMODELED;
      }
      if (s[i] != 's' && s[i] != 'b')
        return SHELL_DEP_EUNMODELED;
      shell_source_span_t arg = {0};
      if (next == args.count)
        b.missing++;
      else
        arg = args.fields[next++];
      const char *v = bank + arg.start;
      if (s[i] == 'b') {
        for (unsigned j = 0; j < arg.length; ++j) {
          if (v[j] == '\\' && j + 1 < arg.length && v[j + 1] == 'c') {
            b.cancelled = true;
            goto finish;
          }
          if (v[j] == '\\') {
            shell_dep_error_t err = escape(&b, v, arg.length, &j, true);
            if (err)
              return err;
          } else if (!append(&b, v + j, 1))
            return SHELL_DEP_ETRUNC;
        }
      } else {
        unsigned n = arg.length < precision ? arg.length : precision;
        unsigned pad = width > n ? width - n : 0;
        if (pad > SHELL_ACT_BYTES - b.length ||
            n > SHELL_ACT_BYTES - b.length - pad)
          return SHELL_DEP_ETRUNC;
        memset(b.bytes + b.length + (left ? n : 0), ' ', pad);
        memcpy(b.bytes + b.length + (left ? 0 : pad), v, n);
        b.length += pad + n;
      }
    }
    b.end[b.cycles - 1] = b.length;
    b.supplied[b.cycles - 1] = (unsigned char)(next - begin);
    if (next == begin)
      break;
  } while (next < args.count);
finish:
  b.end[b.cycles - 1] = b.length;
  b.supplied[b.cycles - 1] = (unsigned char)(next - begin);
  b.consumed = next - 1;
  *out = b;
  return SHELL_DEP_OK;
}
