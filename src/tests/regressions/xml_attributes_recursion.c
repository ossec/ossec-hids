#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "os_xml.h"

/* _getattributes() used to recurse once per attribute (about 16 KiB of
 * stack each), so an element with a few hundred attributes exhausted the
 * stack of any OS_ReadXML() caller (e.g. a pushed agent.conf).
 */
int main(void) {
    const char *xml_file = "xml_attributes_recursion.xml";
    const char *xml_path[] = { "e", NULL };
    FILE *fp;
    int i;
    char **attrs;
    OS_XML xml;

    /* Create an element with far more attributes than the stack can hold */
    fp = fopen(xml_file, "w");
    if (!fp) {
        perror("fopen");
        return 1;
    }

    fprintf(fp, "<e");
    for (i = 0; i < 4000; i++) {
        fprintf(fp, " a%d=\"x\"", i);
    }
    fprintf(fp, "></e>\n");
    fclose(fp);

    /* Parse it: a correct reader accepts it and keeps every attribute */
    if (OS_ReadXML(xml_file, &xml) < 0) {
        printf("FAIL: Parsing failed: %s\n", xml.err);
        unlink(xml_file);
        return 1;
    }

    attrs = OS_GetAttributes(&xml, xml_path);
    if (!attrs) {
        printf("FAIL: No attributes returned.\n");
        OS_ClearXML(&xml);
        unlink(xml_file);
        return 1;
    }

    for (i = 0; attrs[i]; i++);
    if (i != 4000) {
        printf("FAIL: Expected 4000 attributes, got %d.\n", i);
        OS_ClearXML(&xml);
        unlink(xml_file);
        return 1;
    }

    printf("PASS: Parsed 4000 attributes on one element.\n");
    for (i = 0; attrs[i]; i++) {
        free(attrs[i]);
    }
    free(attrs);
    OS_ClearXML(&xml);
    unlink(xml_file);
    return 0;
}
