/* OSSEC's shared headers only need the socket address types from <winsock2.h> */
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
int closesocket(int s);
