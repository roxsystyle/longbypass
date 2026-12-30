#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <sys/sysctl.h>
#import <sys/proc.h>
#import <sys/stat.h>
#import <fcntl.h>
#import <unistd.h>
#import <dirent.h>
#import <errno.h>
#import <stdarg.h>
#import <stdlib.h>
#import <ctype.h>
#import <string.h>
#import <strings.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);

static const char* kBad[] = {
    "Tsunde","Powersoft","LongBypass","ESign","TrollStore","Filza",
    "Cydia","Sileo","Zebra","Procursus","var/jb","Substrate",
    "ElleKit","frida","Frida","unc0ver","palera1n","checkra1n",
    "TS_DEV_UNLOCK","libhooker"
};
static const size_t kBadN = sizeof(kBad)/sizeof(kBad[0]);

static inline BOOL bad(const char* p) {
    if (!p) return NO;
    for (size_t i = 0; i < kBadN; i++) {
        const char* n = kBad[i];
        size_t nl = strlen(n);
        if (!nl) continue;
        for (const char* s = p; *s; s++) {
            size_t j = 0;
            while (j < nl && s[j] && tolower((unsigned char)s[j]) == tolower((unsigned char)n[j])) j++;
            if (j == nl) return YES;
        }
    }
    return NO;
}

static void* libcH = NULL;
static void* dyldH = NULL;

static void* resolveSym(const char* name) {
    void* p = NULL;
    if (!libcH) libcH = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY);
    if (libcH) p = dlsym(libcH, name);
    if (!p) {
        if (!dyldH) dyldH = dlopen("/usr/lib/system/libdyld.dylib", RTLD_LAZY);
        if (dyldH) p = dlsym(dyldH, name);
    }
    if (!p) p = dlsym(RTLD_NEXT, name);
    if (!p) p = dlsym(RTLD_DEFAULT, name);
    return p;
}

static uint32_t (*o_cnt)(void);
static const char* (*o_name)(uint32_t);
static const struct mach_header* (*o_hdr)(uint32_t);
static uint32_t *g_map; static uint32_t g_n;

static void rebuild(void) {
    if (!o_cnt || !o_name) return;
    uint32_t rc = o_cnt();
    free(g_map); g_map = calloc(rc+1,sizeof(uint32_t)); g_n = 0;
    for (uint32_t i=0;i<rc;i++) {
        if (bad(o_name(i))) continue;
        g_map[g_n++] = i;
    }
}
static uint32_t h_cnt(void){ if(!o_cnt) return 0; if(!g_map) rebuild(); return g_n; }
static const char* h_name(uint32_t i){ if(!o_name) return ""; if(!g_map) rebuild(); return i<g_n ? o_name(g_map[i]) : ""; }
static const struct mach_header* h_hdr(uint32_t i){ if(!o_hdr) return NULL; if(!g_map) rebuild(); return i<g_n ? o_hdr(g_map[i]) : NULL; }

static const char** (*o_ocn)(unsigned int*);
static const char** h_ocn(unsigned int* c) {
    if (!o_ocn) return NULL;
    unsigned int n = 0;
    const char** r = o_ocn(&n);
    if (!r) return NULL;
    const char** out = calloc(n + 1, sizeof(char*));
    unsigned int k = 0;
    for (unsigned int i = 0; i < n; i++) if (!bad(r[i])) out[k++] = r[i];
    if (c) *c = k;
    return out;
}

static int (*o_dladdr)(const void*, Dl_info*);
static int h_dladdr(const void* a, Dl_info* i) {
    int r = o_dladdr ? o_dladdr(a, i) : 0;
    if (r && i && bad(i->dli_fname)) return 0;
    return r;
}

static int (*o_stat)(const char*,struct stat*);
static int (*o_lstat)(const char*,struct stat*);
static int (*o_access)(const char*,int);
static FILE* (*o_fopen)(const char*,const char*);
static int (*o_open)(const char*,int,...);
static DIR* (*o_opendir)(const char*);

static int h_stat(const char* p,struct stat* b){ if(bad(p)){errno=ENOENT;return -1;} return o_stat ? o_stat(p,b) : -1; }
static int h_lstat(const char* p,struct stat* b){ if(bad(p)){errno=ENOENT;return -1;} return o_lstat ? o_lstat(p,b) : -1; }
static int h_access(const char* p,int m){ if(bad(p)){errno=ENOENT;return -1;} return o_access ? o_access(p,m) : -1; }
static FILE* h_fopen(const char* p,const char* m){ if(bad(p)){errno=ENOENT;return NULL;} return o_fopen ? o_fopen(p,m) : NULL; }
static int h_open(const char* p,int f,...){ if(bad(p)){errno=ENOENT;return -1;} va_list a; va_start(a,f); mode_t m=va_arg(a,mode_t); va_end(a); return o_open ? o_open(p,f,m) : -1; }
static DIR* h_opendir(const char* p){ if(bad(p)){errno=ENOENT;return NULL;} return o_opendir ? o_opendir(p) : NULL; }

static int (*o_sysctl)(int*,u_int,void*,size_t*,void*,size_t);
static int h_sysctl(int* n,u_int nl,void* oldp,size_t* ol,void* np,size_t nlen){
    if (!o_sysctl) return -1;
    int r = o_sysctl(n,nl,oldp,ol,np,nlen);
    if (r==0 && n && oldp && nl>=4 && n[0]==CTL_KERN && n[1]==KERN_PROC && n[2]==KERN_PROC_PID) {
        struct kinfo_proc* kp = (struct kinfo_proc*)oldp;
        kp->kp_proc.p_flag &= ~(P_TRACED|P_LTRACED);
    }
    return r;
}

static int (*o_sctlbyname)(const char*,void*,size_t*,void*,size_t);
static int h_sctlbyname(const char* n,void* o,size_t* ol,void* np,size_t nl){
    if (!o_sctlbyname) return -1;
    int r = o_sctlbyname(n,o,ol,np,nl);
    if (r==0 && n && o && strcmp(n,"kern.proc.pid")==0) {
        struct kinfo_proc* kp = (struct kinfo_proc*)o;
        kp->kp_proc.p_flag &= ~(P_TRACED|P_LTRACED);
    }
    return r;
}

static int (*o_csops)(pid_t,unsigned int,void*,size_t);
static int h_csops(pid_t p,unsigned int ops,void* u,size_t sz){
    if (!o_csops) return -1;
    int r = o_csops(p,ops,u,sz);
    if (r==0 && ops==0 && u && sz>=4) *(uint32_t*)u |= 0x1;
    return r;
}

static char* (*o_getenv)(const char*);
static char* h_getenv(const char* n){
    if (n && (strstr(n,"DYLD_")||strcasestr(n,"SUBSTRATE")||strcasestr(n,"FISHHOOK"))) return NULL;
    return o_getenv ? o_getenv(n) : NULL;
}

static char* (*o_strstr)(const char*,const char*);
static char* (*o_strcasestr)(const char*,const char*);
static char* h_strstr(const char* h,const char* nd){ if(bad(nd)) return NULL; return o_strstr ? o_strstr(h,nd) : NULL; }
static char* h_strcasestr(const char* h,const char* nd){ if(bad(nd)) return NULL; return o_strcasestr ? o_strcasestr(h,nd) : NULL; }

__attribute__((used, section("__DATA,__interpose")))
static struct { const void *repl; const void *orig; } g_interpose[] = {
    { (const void *)h_cnt, (const void *)_dyld_image_count },
    { (const void *)h_name, (const void *)_dyld_get_image_name },
    { (const void *)h_hdr, (const void *)_dyld_get_image_header },
    { (const void *)h_ocn, (const void *)objc_copyImageNames },
    { (const void *)h_dladdr, (const void *)dladdr },
    { (const void *)h_stat, (const void *)stat },
    { (const void *)h_lstat, (const void *)lstat },
    { (const void *)h_access, (const void *)access },
    { (const void *)h_fopen, (const void *)fopen },
    { (const void *)h_open, (const void *)open },
    { (const void *)h_opendir, (const void *)opendir },
    { (const void *)h_sysctl, (const void *)sysctl },
    { (const void *)h_sctlbyname, (const void *)sysctlbyname },
    { (const void *)h_csops, (const void *)csops },
    { (const void *)h_getenv, (const void *)getenv },
    { (const void *)h_strstr, (const void *)strstr },
    { (const void *)h_strcasestr, (const void *)strcasestr },
};

__attribute__((constructor)) static void init_bypass(void) {
    o_cnt = resolveSym("_dyld_image_count");
    o_name = resolveSym("_dyld_get_image_name");
    o_hdr = resolveSym("_dyld_get_image_header");
    o_ocn = resolveSym("objc_copyImageNames");
    o_dladdr = resolveSym("dladdr");
    o_stat = resolveSym("stat");
    o_lstat = resolveSym("lstat");
    o_access = resolveSym("access");
    o_fopen = resolveSym("fopen");
    o_open = resolveSym("open");
    o_opendir = resolveSym("opendir");
    o_sysctl = resolveSym("sysctl");
    o_sctlbyname = resolveSym("sysctlbyname");
    o_csops = resolveSym("csops");
    o_getenv = resolveSym("getenv");
    o_strstr = resolveSym("strstr");
    o_strcasestr = resolveSym("strcasestr");
    rebuild();
}
