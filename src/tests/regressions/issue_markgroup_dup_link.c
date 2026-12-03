/*
 * Regression: OS_MarkGroup() linked an if_matched_group list once per tree node
 *
 * CWE-405
 *
 * A rule added with <if_group> has one RuleNode below every rule of that
 * group, all pointing to the same RuleInfo. OS_MarkGroup() walks the nodes
 * and appended orig_rule->group_search to ruleinfo->group_prev_matched[] on
 * every visit, so the same list was linked once per node. analysisd then
 * stored each alert of that rule once per entry, and Search_LastGroups()
 * counted every copy towards the frequency of the if_matched_group rule
 * (shipped rule 40111 has 72 nodes: one alert was 72 events for 40112/40501).
 *
 * This test fails while a rule with three nodes gets more than one entry
 * for the same list.
 *
 * Build (from src/):
 *   make -f tests/regressions/Makefile issue_markgroup_dup_link
 *
 * Run:
 *   ./issue_markgroup_dup_link
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "rules.h"
#include "os_regex/os_regex.h"

static int failures = 0;

static void expect_eq(const char *what, long got, long want)
{
    if (got != want) {
        fprintf(stderr, "FAIL: %s is %ld, want %ld\n", what, got, want);
        failures++;
    }
}

static RuleInfo *new_rule(int sigid, int level, const char *group)
{
    RuleInfo *rule = (RuleInfo *)calloc(1, sizeof(RuleInfo));

    if (rule == NULL) {
        fprintf(stderr, "FAIL: calloc RuleInfo\n");
        exit(1);
    }
    rule->sigid = sigid;
    rule->level = level;
    rule->group = strdup(group);
    return rule;
}

/* A rule with if_matched_group, as Rules_OP_ReadRules() prepares it */
static RuleInfo *new_group_counter(int sigid, const char *matched_group)
{
    RuleInfo *rule = new_rule(sigid, 10, "counter,");

    rule->if_matched_group = (OSMatch *)calloc(1, sizeof(OSMatch));
    if (rule->if_matched_group == NULL ||
            !OSMatch_Compile(matched_group, rule->if_matched_group, 0)) {
        fprintf(stderr, "FAIL: OSMatch_Compile(%s)\n", matched_group);
        exit(1);
    }
    rule->group_search = OSList_Create();
    if (rule->group_search == NULL) {
        fprintf(stderr, "FAIL: OSList_Create\n");
        exit(1);
    }
    return rule;
}

static int count_nodes(RuleNode *node, const RuleInfo *rule)
{
    int count = 0;

    while (node) {
        if (node->ruleinfo == rule) {
            count++;
        }
        if (node->child) {
            count += count_nodes(node->child, rule);
        }
        node = node->next;
    }
    return count;
}

/* What analysisd does with an event of a rule that fired */
static void store_event(RuleInfo *rule, void *event)
{
    unsigned int i;

    for (i = 0; i < rule->group_prev_matched_sz; i++) {
        if (!OSList_AddData(rule->group_prev_matched[i], event)) {
            fprintf(stderr, "FAIL: OSList_AddData\n");
            exit(1);
        }
    }
}

int main(void)
{
    RuleInfo *feeder;
    RuleInfo *single;
    RuleInfo *first;
    RuleInfo *second;
    int event = 0;

    OS_CreateRuleList();
    OS_AddRule(new_rule(100, 3, "parents,"));
    OS_AddRule(new_rule(101, 3, "parents,"));
    OS_AddRule(new_rule(102, 3, "parents,"));

    /* One node below each of the three parents */
    feeder = new_rule(200, 5, "feeds,");
    feeder->if_group = strdup("parents");
    OS_AddChild(feeder);
    expect_eq("nodes of the if_group rule", count_nodes(OS_GetFirstRule(), feeder), 3);

    /* Same group, one node */
    single = new_rule(300, 5, "feeds,");
    OS_AddRule(single);

    first = new_group_counter(400, "feeds");
    OS_MarkGroup(NULL, first);

    expect_eq("single-node rule: lists", single->group_prev_matched_sz, 1);
    expect_eq("if_group rule: lists after one if_matched_group rule",
              feeder->group_prev_matched_sz, 1);
    if (feeder->group_prev_matched == NULL ||
            feeder->group_prev_matched[0] != first->group_search ||
            feeder->group_prev_matched[1] != NULL) {
        fprintf(stderr, "FAIL: if_group rule is not linked to exactly the first list\n");
        failures++;
    }

    /* A second if_matched_group rule still gets its own entry */
    second = new_group_counter(401, "feeds");
    OS_MarkGroup(NULL, second);

    expect_eq("if_group rule: lists after two if_matched_group rules",
              feeder->group_prev_matched_sz, 2);
    if (feeder->group_prev_matched == NULL ||
            feeder->group_prev_matched[0] != first->group_search ||
            feeder->group_prev_matched[1] != second->group_search ||
            feeder->group_prev_matched[2] != NULL) {
        fprintf(stderr, "FAIL: if_group rule is not linked to each list once\n");
        failures++;
    }

    /* One event of the rule is one event in each history */
    store_event(feeder, &event);
    expect_eq("events in the first history", first->group_search->currently_size, 1);
    expect_eq("events in the second history", second->group_search->currently_size, 1);

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
