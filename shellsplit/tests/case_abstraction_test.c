#include "shell_abstract.h"
#include <stdio.h>
#include <string.h>

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);          \
      return false;                                                            \
    }                                                                          \
  } while (0)

static bool empty_case_display(void) {
  const char *source = "case x in esac";
  shell_abstract_command_t *a = NULL;
  bool ok = shell_abstract_command_parse(source, strlen(source), &a) ==
                SHELL_ABSTRACT_OK &&
            a && a->display_text && !strcmp(a->display_text, source) &&
            a->element_count == 0;
  shell_abstract_command_free(a);
  CHECK(ok);
  return true;
}

/* The projection must preserve nonoverlapping physical source coordinates. */
static bool valid_elements(const char *source,
                           const shell_abstract_command_t *a) {
  size_t end = 0, length = strlen(source);
  for (size_t i = 0; i < a->element_count; i++) {
    const shell_abstract_element_t *e = a->elements[i];
    if (e->start < end || e->end <= e->start || e->end > length ||
        strlen(e->original) != e->end - e->start ||
        memcmp(e->original, source + e->start, e->end - e->start))
      return false;
    end = e->end;
  }
  return a->display_text != NULL;
}

static bool case_selector_expansions(void) {
  static const struct {
    const char *source;
    shell_abstract_type_t type;
    bool vars, pos, special, cmd, arith;
  } cases[] = {
      {"case \"$x\" in esac", SHELL_ABSTRACT_EV, true, false, false, false,
       false},
      {"case ${x:-$1} in a) :;; esac", SHELL_ABSTRACT_EV, true, true, false,
       false, false},
      {"case ${x:-$?} in esac", SHELL_ABSTRACT_EV, true, false, true, false,
       false},
      {"case a$(printf b) in esac", SHELL_ABSTRACT_CS, false, false, false,
       true, false},
      {"case $((1+2)) in esac", SHELL_ABSTRACT_AR, false, false, false, false,
       true},
      {"case $x* in a) :;; esac", SHELL_ABSTRACT_EV, true, false, false, false,
       false},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *a = NULL;
    const char *source = cases[i].source;
    bool ok = shell_abstract_command_parse(source, strlen(source), &a) ==
                  SHELL_ABSTRACT_OK &&
              a && a->element_count == 1 && valid_elements(source, a) &&
              a->elements[0]->type == cases[i].type &&
              a->has_variables == cases[i].vars &&
              a->has_pos_vars == cases[i].pos &&
              a->has_special_vars == cases[i].special &&
              a->has_cmd_subst == cases[i].cmd &&
              a->has_arithmetic == cases[i].arith && !a->has_globs;
    shell_abstract_command_free(a);
    CHECK(ok);
  }
  return true;
}

static bool detached_compound_redirects(void) {
  static const struct {
    const char *source;
    size_t count;
    bool vars, cmd;
    shell_abstract_type_t type;
  } cases[] = {
      {"case x in esac >file", 1, false, false, SHELL_ABSTRACT_REDIR},
      {"case x in x) :;; esac >file", 1, false, false, SHELL_ABSTRACT_REDIR},
      {"case x in esac >\"$x\"", 1, false, false, SHELL_ABSTRACT_REDIR},
      {"case x in esac >&$fd", 1, true, false, SHELL_ABSTRACT_EV},
      {"case x in esac >$(printf file)", 1, false, true, SHELL_ABSTRACT_REDIR},
      {"if :; then case x in esac >a; fi >b", 2, false, false,
       SHELL_ABSTRACT_REDIR},
      {"{ :; } >file", 1, false, false, SHELL_ABSTRACT_REDIR},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *a = NULL;
    const char *source = cases[i].source;
    bool ok = shell_abstract_command_parse(source, strlen(source), &a) ==
                  SHELL_ABSTRACT_OK &&
              a && a->has_redirects && a->element_count == cases[i].count &&
              valid_elements(source, a) && a->has_variables == cases[i].vars &&
              a->has_cmd_subst == cases[i].cmd;
    if (ok)
      for (size_t j = 0; j < a->element_count; j++)
        ok &= a->elements[j]->type == cases[i].type;
    shell_abstract_command_free(a);
    CHECK(ok);
  }
  return true;
}

static bool detached_heredoc_features(void) {
  static const struct {
    const char *source;
    bool cmd;
  } cases[] = {
      {"case x in esac <<E\n$(:)\nE\n", true},
      {"case x in x) :;; esac <<E\n`:`\nE\n", true},
      {"case x in esac <<E\n${x:-$(:)}\nE\n", true},
      {"case x in esac <<E\n$(<file)\nE\n", true},
      {"case x in esac <<'E'\n$(:)\nE\n", false},
      {"case x in esac <<E\n\\$(:)\n<(literal)\nE\n", false},
      {"case x in esac <<'A' <<B\n$(:)\nA\n$(:)\nB\n", true},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    shell_abstract_command_t *a = NULL;
    const char *source = cases[i].source;
    bool ok = shell_abstract_command_parse(source, strlen(source), &a) ==
                  SHELL_ABSTRACT_OK &&
              a && a->has_redirects && a->has_cmd_subst == cases[i].cmd &&
              !a->has_variables && a->element_count == 0 &&
              valid_elements(source, a);
    shell_abstract_command_free(a);
    CHECK(ok);
  }
  return true;
}

static bool case_pattern_globs(void) {
  static const struct {
    const char *source;
    bool glob;
  } cases[] = {
      {"case x in *) :;; esac", true},
      {"case x in (a | b*) :;; esac", true},
      {"case x in x) :;; y*) :;; esac", true},
      {"if :; then case x in *) :;; esac; fi", true},
      {"case x in '*' ) :;; esac", false},
      {"case x in a | \\* ) :;; esac", false},
      {"case x in a) :;; esac >*", false},
      {"case * in x) :;; esac", false},
      {"case x in esac", false},
      {"[[ x == * ]]", true},
  };
  unsigned failures = 0;
  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    shell_abstract_command_t *result = NULL;
    shell_abstract_status_t status = shell_abstract_command_parse(
        cases[i].source, strlen(cases[i].source), &result);
    if (status != SHELL_ABSTRACT_OK || !result ||
        result->has_globs != cases[i].glob) {
      fprintf(stderr, "case %zu failed: %s (status %d, glob %d, expected %d)\n",
              i, cases[i].source, status, result ? result->has_globs : -1,
              cases[i].glob);
      failures++;
    }
    shell_abstract_command_free(result);
  }
  return failures == 0;
}

int main(void) {
  return !(empty_case_display() && case_selector_expansions() &&
           detached_compound_redirects() && detached_heredoc_features() &&
           case_pattern_globs());
}
