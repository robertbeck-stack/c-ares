/* MIT License
 *
 * Copyright (c) 2005, 2013 Dominick Meglio
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * SPDX-License-Identifier: MIT
 */
#include "ares_private.h"

#ifdef HAVE_GETSERVBYPORT_R
#  if !defined(GETSERVBYPORT_R_ARGS) || (GETSERVBYPORT_R_ARGS < 4) || \
    (GETSERVBYPORT_R_ARGS > 6)
#    error "you MUST specify a valid number of arguments for getservbyport_r"
#  endif
#endif

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif
#ifdef HAVE_NETDB_H
#  include <netdb.h>
#endif
#ifdef HAVE_ARPA_INET_H
#  include <arpa/inet.h>
#endif

#include "ares_nameser.h"

#ifdef HAVE_NET_IF_H
#  include <net/if.h>
#endif
#if defined(USE_WINSOCK) && defined(HAVE_IPHLPAPI_H)
#  include <iphlpapi.h>
#endif

#include "ares_ipv6.h"

struct nameinfo_query {
  ares_nameinfo_callback callback;
  void                  *arg;

  union {
    struct sockaddr_in  addr4;
    struct sockaddr_in6 addr6;
  } addr;

  int          family;
  unsigned int flags;
  size_t       timeouts;
};

static void nameinfo_callback(void *arg, int status, int timeouts,
                              struct hostent *host);
static ares_status_t lookup_service(unsigned short port, unsigned int flags,
                                    char **out);
static ares_status_t format_ipaddr(int family, const struct sockaddr_in *addr4,
                                   const struct sockaddr_in6 *addr6,
                                   unsigned int flags, char **out);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
static ares_status_t append_scopeid(const struct sockaddr_in6 *addr6,
                                    unsigned int flags, ares_buf_t *buf);
#endif

static void ares_getnameinfo_int(ares_channel_t        *channel,
                                 const struct sockaddr *sa,
                                 ares_socklen_t salen, int flags_int,
                                 ares_nameinfo_callback callback, void *arg)
{
  const struct sockaddr_in  *addr  = NULL;
  const struct sockaddr_in6 *addr6 = NULL;
  struct nameinfo_query     *niquery;
  unsigned short             port  = 0;
  unsigned int               flags = (unsigned int)flags_int;

  /* Validate socket address family and length */
  if (sa && sa->sa_family == AF_INET &&
      salen >= (ares_socklen_t)sizeof(struct sockaddr_in)) {
    addr = CARES_INADDR_CAST(const struct sockaddr_in *, sa);
    port = addr->sin_port;
  } else if (sa && sa->sa_family == AF_INET6 &&
             salen >= (ares_socklen_t)sizeof(struct sockaddr_in6)) {
    addr6 = CARES_INADDR_CAST(const struct sockaddr_in6 *, sa);
    port  = addr6->sin6_port;
  } else {
    callback(arg, ARES_ENOTIMP, 0, NULL, NULL);
    return;
  }

  /* If neither, assume they want a host */
  if (!(flags & ARES_NI_LOOKUPSERVICE) && !(flags & ARES_NI_LOOKUPHOST)) {
    flags |= ARES_NI_LOOKUPHOST;
  }

  /* All they want is a service, no need for DNS */
  if ((flags & ARES_NI_LOOKUPSERVICE) && !(flags & ARES_NI_LOOKUPHOST)) {
    char         *service = NULL;
    ares_status_t status;

    status = lookup_service((unsigned short)(port & 0xffff), flags, &service);
    callback(arg, (int)status, 0, NULL, service);
    ares_free(service);
    return;
  }

  /* They want a host lookup */
  if (flags & ARES_NI_LOOKUPHOST) {
    /* A numeric host can be handled without DNS */
    if (flags & ARES_NI_NUMERICHOST) {
      char         *ipstr   = NULL;
      char         *service = NULL;
      ares_status_t status;

      /* Specifying not to lookup a host, but then saying a host
       * is required has to be illegal.
       */
      if (flags & ARES_NI_NAMEREQD) {
        callback(arg, ARES_EBADFLAGS, 0, NULL, NULL);
        return;
      }
      status = format_ipaddr(sa->sa_family, addr, addr6, flags, &ipstr);
      if (status == ARES_SUCCESS && (flags & ARES_NI_LOOKUPSERVICE)) {
        status =
          lookup_service((unsigned short)(port & 0xffff), flags, &service);
      }
      if (status != ARES_SUCCESS) {
        ares_free(ipstr);
        ares_free(service);
        callback(arg, (int)status, 0, NULL, NULL);
        return;
      }
      callback(arg, ARES_SUCCESS, 0, ipstr, service);
      ares_free(ipstr);
      ares_free(service);
      return;
    } else {
      /* This is where a DNS lookup becomes necessary */
      niquery = ares_malloc(sizeof(struct nameinfo_query));
      if (!niquery) {
        callback(arg, ARES_ENOMEM, 0, NULL, NULL);
        return;
      }
      niquery->callback = callback;
      niquery->arg      = arg;
      niquery->flags    = flags;
      niquery->timeouts = 0;
      if (sa->sa_family == AF_INET) {
        niquery->family = AF_INET;
        memcpy(&niquery->addr.addr4, addr, sizeof(niquery->addr.addr4));
        ares_gethostbyaddr_nolock(channel, &addr->sin_addr,
                                  sizeof(struct in_addr), AF_INET,
                                  nameinfo_callback, niquery);
      } else {
        niquery->family = AF_INET6;
        memcpy(&niquery->addr.addr6, addr6, sizeof(niquery->addr.addr6));
        ares_gethostbyaddr_nolock(channel, &addr6->sin6_addr,
                                  sizeof(struct ares_in6_addr), AF_INET6,
                                  nameinfo_callback, niquery);
      }
    }
  }
}

void ares_getnameinfo(ares_channel_t *channel, const struct sockaddr *sa,
                      ares_socklen_t salen, int flags_int,
                      ares_nameinfo_callback callback, void *arg)
{
  if (channel == NULL) {
    return;
  }

  ares_channel_lock(channel);
  /* Notifications raised along the way are delivered once this whole call
   * has unwound, not from inside the internals it runs.  See
   * ares_deferred_cb_enter(). */
  ares_deferred_cb_enter(channel);
  ares_getnameinfo_int(channel, sa, salen, flags_int, callback, arg);
  ares_deferred_cb_leave(channel);
  ares_channel_unlock(channel);
}

static void nameinfo_callback(void *arg, int status, int timeouts,
                              struct hostent *host)
{
  struct nameinfo_query *niquery  = (struct nameinfo_query *)arg;
  char                  *service  = NULL;
  char                  *node_dup = NULL;
  ares_status_t          rc       = ARES_SUCCESS;

  niquery->timeouts += (size_t)timeouts;
  if (status == ARES_SUCCESS) {
    char *node = host->h_name;

    /* They want a service too */
    if (niquery->flags & ARES_NI_LOOKUPSERVICE) {
      unsigned short port = (niquery->family == AF_INET)
                              ? niquery->addr.addr4.sin_port
                              : niquery->addr.addr6.sin6_port;
      rc                  = lookup_service(port, niquery->flags, &service);
      if (rc != ARES_SUCCESS) {
        goto fail;
      }
    }
    /* NOFQDN means we have to strip off the domain name portion.  We do
     * this by determining our own domain name, then searching the string
     * for this domain name and removing it.
     */
#ifdef HAVE_GETHOSTNAME
    if (niquery->flags & ARES_NI_NOFQDN) {
      char                 buf[255] = "";
      const unsigned char *dot;
      if (gethostname(buf, (GETHOSTNAME_TYPE_ARG2)sizeof(buf)) != 0) {
        buf[0] = '\0';
      }
      buf[sizeof(buf) - 1] = '\0';
      dot = ares_memmem((const unsigned char *)buf, ares_strlen(buf),
                        (const unsigned char *)".", 1);
      if (dot != NULL &&
          ares_str_caseendswith(host->h_name, (const char *)dot)) {
        size_t      host_len   = ares_strlen(host->h_name);
        size_t      domain_len = ares_strlen((const char *)dot);
        ares_buf_t *nbuf       = ares_buf_create();
        if (nbuf == NULL) {
          rc = ARES_ENOMEM;
          goto fail;
        }
        if (host_len > domain_len) {
          rc = ares_buf_append(nbuf, (const unsigned char *)host->h_name,
                               host_len - domain_len);
          if (rc != ARES_SUCCESS) {
            ares_buf_destroy(nbuf);
            goto fail;
          }
        }
        node_dup = ares_buf_finish_str(nbuf, NULL);
        if (node_dup == NULL) {
          ares_buf_destroy(nbuf); /* LCOV_EXCL_LINE: OutOfMemory */
          rc = ARES_ENOMEM;       /* LCOV_EXCL_LINE: OutOfMemory */
          goto fail;              /* LCOV_EXCL_LINE: OutOfMemory */
        }
        node = node_dup;
      }
    }
#endif
    niquery->callback(niquery->arg, ARES_SUCCESS, (int)niquery->timeouts, node,
                      service);
    ares_free(node_dup);
    ares_free(service);
    ares_free(niquery);
    return;
  }
  /* We couldn't find the host, but it's OK, we can use the IP */
  else if (status == ARES_ENOTFOUND && !(niquery->flags & ARES_NI_NAMEREQD)) {
    rc = format_ipaddr(niquery->family, &niquery->addr.addr4,
                       &niquery->addr.addr6, niquery->flags, &node_dup);
    if (rc != ARES_SUCCESS) {
      goto fail;
    }
    /* They want a service too */
    if (niquery->flags & ARES_NI_LOOKUPSERVICE) {
      unsigned short port = (niquery->family == AF_INET)
                              ? niquery->addr.addr4.sin_port
                              : niquery->addr.addr6.sin6_port;
      rc                  = lookup_service(port, niquery->flags, &service);
      if (rc != ARES_SUCCESS) {
        goto fail;
      }
    }
    niquery->callback(niquery->arg, ARES_SUCCESS, (int)niquery->timeouts,
                      node_dup, service);
    ares_free(node_dup);
    ares_free(service);
    ares_free(niquery);
    return;
  }
  niquery->callback(niquery->arg, status, (int)niquery->timeouts, NULL, NULL);
  ares_free(niquery);
  return;

fail:
  ares_free(node_dup);
  ares_free(service);
  niquery->callback(niquery->arg, (int)rc, (int)niquery->timeouts, NULL, NULL);
  ares_free(niquery);
}

static ares_status_t lookup_service(unsigned short port, unsigned int flags,
                                    char **out)
{
  const char     *proto;
  struct servent *sep;
#ifdef HAVE_GETSERVBYPORT_R
  struct servent se;
  char           tmpbuf[4096];
#endif

  *out = NULL;

  if (port == 0) {
    return ARES_SUCCESS;
  }

  if (flags & ARES_NI_NUMERICSERV) {
    sep = NULL;
  } else {
    if (flags & ARES_NI_UDP) {
      proto = "udp";
    } else if (flags & ARES_NI_SCTP) {
      proto = "sctp";
    } else if (flags & ARES_NI_DCCP) {
      proto = "dccp";
    } else {
      proto = "tcp";
    }
#ifdef HAVE_GETSERVBYPORT_R
    memset(&se, 0, sizeof(se));
    sep = &se;
    memset(tmpbuf, 0, sizeof(tmpbuf));
#  if GETSERVBYPORT_R_ARGS == 6
    if (getservbyport_r(port, proto, &se, (void *)tmpbuf, sizeof(tmpbuf),
                        &sep) != 0) {
      sep = NULL; /* LCOV_EXCL_LINE: buffer large so this never fails */
    }
#  elif GETSERVBYPORT_R_ARGS == 5
    sep = getservbyport_r(port, proto, &se, (void *)tmpbuf, sizeof(tmpbuf));
#  elif GETSERVBYPORT_R_ARGS == 4
    if (getservbyport_r(port, proto, &se, (void *)tmpbuf) != 0) {
      sep = NULL;
    }
#  else
    /* Lets just hope the OS uses TLS! */
    sep = getservbyport(port, proto);
#  endif
#else
    /* Lets just hope the OS uses TLS! */
#  if (defined(NETWARE) && !defined(__NOVELL_LIBC__))
    sep = getservbyport(port, (char *)proto);
#  else
    sep = getservbyport(port, proto);
#  endif
#endif
  }

  if (sep && sep->s_name) {
    *out = ares_strdup(sep->s_name);
    if (*out == NULL) {
      return ARES_ENOMEM;
    }
  } else {
    ares_buf_t   *buf = ares_buf_create();
    ares_status_t status;
    if (buf == NULL) {
      return ARES_ENOMEM;
    }
    status = ares_buf_append_num_dec(buf, (size_t)ntohs(port), 0);
    if (status != ARES_SUCCESS) {
      ares_buf_destroy(buf);
      return status;
    }
    *out = ares_buf_finish_str(buf, NULL);
    if (*out == NULL) {
      ares_buf_destroy(buf); /* LCOV_EXCL_LINE: OutOfMemory */
      return ARES_ENOMEM;    /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;
}

static ares_status_t format_ipaddr(int family, const struct sockaddr_in *addr4,
                                   const struct sockaddr_in6 *addr6,
                                   unsigned int flags, char **out)
{
  ares_buf_t   *buf = NULL;
  char          ipstr[INET6_ADDRSTRLEN];
  ares_status_t status;

  *out = NULL;

  buf = ares_buf_create();
  if (buf == NULL) {
    return ARES_ENOMEM;
  }

  if (family == AF_INET6) {
    ares_inet_ntop(AF_INET6, &addr6->sin6_addr, ipstr, sizeof(ipstr));
  } else {
    ares_inet_ntop(AF_INET, &addr4->sin_addr, ipstr, sizeof(ipstr));
  }

  status = ares_buf_append_str(buf, ipstr);
  if (status != ARES_SUCCESS) {
    goto done;
  }

#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
  if (family == AF_INET6) {
    status = append_scopeid(addr6, flags, buf);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }
#else
  (void)flags;
#endif

  *out = ares_buf_finish_str(buf, NULL);
  if (*out == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }
  buf = NULL;

done:
  ares_buf_destroy(buf);
  return status;
}

#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
static ares_status_t append_scopeid(const struct sockaddr_in6 *addr6,
                                    unsigned int flags, ares_buf_t *buf)
{
  ares_status_t status;
#  ifdef HAVE_IF_INDEXTONAME
  char ifname[IF_NAMESIZE + 1];
  int  is_ll;
  int  is_mcll;
#  endif

  status = ares_buf_append_byte(buf, '%');
  if (status != ARES_SUCCESS) {
    return status;
  }

#  ifdef HAVE_IF_INDEXTONAME
  is_ll   = IN6_IS_ADDR_LINKLOCAL(&addr6->sin6_addr);
  is_mcll = IN6_IS_ADDR_MC_LINKLOCAL(&addr6->sin6_addr);
  if (!(flags & ARES_NI_NUMERICSCOPE) && (is_ll || is_mcll)) {
    memset(ifname, 0, sizeof(ifname));
    if (if_indextoname(addr6->sin6_scope_id, ifname) != NULL) {
      ifname[IF_NAMESIZE] = '\0';
      return ares_buf_append_str(buf, ifname);
    }
  }
#  else
  (void)flags;
#  endif

  return ares_buf_append_num_dec(buf, (size_t)addr6->sin6_scope_id, 0);
}
#endif

ares_bool_t ares_is_onion_domain(const char *name)
{
  if (ares_str_caseendswith(name, ".onion")) {
    return ARES_TRUE;
  }

  if (ares_str_caseendswith(name, ".onion.")) {
    return ARES_TRUE;
  }

  return ARES_FALSE;
}
