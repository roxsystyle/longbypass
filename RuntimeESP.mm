#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <dlfcn.h>
#import <math.h>

struct Vec3 { float x, y, z; };

typedef void* (*fn_domain_get)();
typedef void** (*fn_get_assemblies)(void*, size_t*);
typedef void* (*fn_assembly_get_image)(void*);
typedef int (*fn_image_class_count)(void*);
typedef void* (*fn_image_get_class)(void*, int);
typedef const char* (*fn_class_get_name)(void*);
typedef const char* (*fn_class_get_namespace)(void*);
typedef void* (*fn_class_get_method)(void*, const char*, int);
typedef void* (*fn_class_get_type)(void*);
typedef void* (*fn_runtime_invoke)(void*, void*, void**, void**);
typedef void* (*fn_object_unbox)(void*);
typedef void* (*fn_obj_get_class)(void*);
typedef size_t (*fn_string_len)(void*);
typedef uint16_t* (*fn_string_chars)(void*);

static fn_domain_get p_domain_get;
static fn_get_assemblies p_get_assemblies;
static fn_assembly_get_image p_assembly_get_image;
static fn_image_class_count p_image_class_count;
static fn_image_get_class p_image_get_class;
static fn_class_get_name p_class_get_name;
static fn_class_get_namespace p_class_get_namespace;
static fn_class_get_method p_class_get_method;
static fn_class_get_type p_class_get_type;
static fn_runtime_invoke p_runtime_invoke;
static fn_object_unbox p_object_unbox;
static fn_obj_get_class p_obj_get_class;
static fn_string_len p_string_len;
static fn_string_chars p_string_chars;

static void* g_CameraClass = NULL;
static void* g_ObjectClass = NULL;
static void* g_TransformClass = NULL;
static void* g_MethodGetMain = NULL;
static void* g_MethodFindObjs = NULL;
static void* g_MethodGetPos = NULL;
static void* g_MethodW2S = NULL;
static void* g_MethodGetName = NULL;
static void* g_TransformType = NULL;

static void* findClass(const char* ns, const char* name) {
    if (!p_domain_get) return NULL;
    void* dom = p_domain_get();
    size_t n = 0;
    void** asms = p_get_assemblies(dom, &n);
    if (!asms) return NULL;
    for (size_t i = 0; i < n; i++) {
        void* img = p_assembly_get_image(asms[i]);
        if (!img) continue;
        int cnt = p_image_class_count(img);
        for (int j = 0; j < cnt; j++) {
            void* k = p_image_get_class(img, j);
            if (!k) continue;
            const char* kn = p_class_get_name(k);
            const char* kns = p_class_get_namespace(k);
            if (kn && strcmp(kn, name) == 0) {
                if (!ns || (kns && strcmp(kns, ns) == 0)) return k;
            }
        }
    }
    return NULL;
}

static NSString* il2cppStringToNS(void* strObj) {
    if (!strObj || !p_string_len || !p_string_chars) return @"";
    size_t len = p_string_len(strObj);
    if (len == 0 || len > 128) return @"";
    uint16_t* chars = p_string_chars(strObj);
    if (!chars) return @"";
    return [NSString stringWithCharacters:chars length:len];
}

static void resolveIl2Cpp(void) {
    p_domain_get = (fn_domain_get)dlsym(RTLD_DEFAULT, "il2cpp_domain_get");
    p_get_assemblies = (fn_get_assemblies)dlsym(RTLD_DEFAULT, "il2cpp_domain_get_assemblies");
    p_assembly_get_image = (fn_assembly_get_image)dlsym(RTLD_DEFAULT, "il2cpp_assembly_get_image");
    p_image_class_count = (fn_image_class_count)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class_count");
    p_image_get_class = (fn_image_get_class)dlsym(RTLD_DEFAULT, "il2cpp_image_get_class");
    p_class_get_name = (fn_class_get_name)dlsym(RTLD_DEFAULT, "il2cpp_class_get_name");
    p_class_get_namespace = (fn_class_get_namespace)dlsym(RTLD_DEFAULT, "il2cpp_class_get_namespace");
    p_class_get_method = (fn_class_get_method)dlsym(RTLD_DEFAULT, "il2cpp_class_get_method_from_name");
    p_class_get_type = (fn_class_get_type)dlsym(RTLD_DEFAULT, "il2cpp_class_get_type");
    p_runtime_invoke = (fn_runtime_invoke)dlsym(RTLD_DEFAULT, "il2cpp_runtime_invoke");
    p_object_unbox = (fn_object_unbox)dlsym(RTLD_DEFAULT, "il2cpp_object_unbox");
    p_obj_get_class = (fn_obj_get_class)dlsym(RTLD_DEFAULT, "il2cpp_object_get_class");
    p_string_len = (fn_string_len)dlsym(RTLD_DEFAULT, "il2cpp_string_length");
    p_string_chars = (fn_string_chars)dlsym(RTLD_DEFAULT, "il2cpp_string_chars");

    if (!p_domain_get) return;

    g_CameraClass    = findClass("UnityEngine", "Camera");
    g_ObjectClass    = findClass("UnityEngine", "Object");
    g_TransformClass = findClass("UnityEngine", "Transform");

    if (g_CameraClass)    g_MethodGetMain = p_class_get_method(g_CameraClass, "get_main", 0);
    if (g_ObjectClass)    g_MethodFindObjs = p_class_get_method(g_ObjectClass, "FindObjectsOfType", 1);
    if (g_TransformClass) {
        g_MethodGetPos = p_class_get_method(g_TransformClass, "get_position", 0);
        g_TransformType = p_class_get_type(g_TransformClass);
    }
    if (g_CameraClass) {
        g_MethodW2S = p_class_get_method(g_CameraClass, "WorldToScreenPoint", 1);
    }
    if (g_ObjectClass) {
        g_MethodGetName = p_class_get_method(g_ObjectClass, "get_name", 0);
    }
}

static bool worldToScreen(void* cam, Vec3 world, Vec3* out) {
    if (!cam || !g_MethodW2S || !p_runtime_invoke || !p_object_unbox) return false;
    void* args[1] = { &world };
    void* exc = NULL;
    void* ret = p_runtime_invoke(g_MethodW2S, cam, args, &exc);
    if (!ret || exc) return false;
    Vec3* res = (Vec3*)p_object_unbox(ret);
    if (!res) return false;
    *out = *res;
    return out->z > 0.1f;
}

@interface LongESPView : UIView
@end

@implementation LongESPView
- (instancetype)initWithFrame:(CGRect)frame {
    self = [super initWithFrame:frame];
    if (self) {
        self.backgroundColor = [UIColor clearColor];
        self.userInteractionEnabled = NO;
    }
    return self;
}

- (void)drawRect:(CGRect)rect {
    if (!p_domain_get || !g_MethodGetMain || !g_MethodFindObjs || !p_runtime_invoke) return;
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;

    void* exc = NULL;
    void* cam = p_runtime_invoke(g_MethodGetMain, NULL, NULL, &exc);
    if (!cam || exc) return;

    void* args[1] = { &g_TransformType };
    void* arrObj = p_runtime_invoke(g_MethodFindObjs, NULL, args, &exc);
    if (!arrObj || exc) return;

    // Il2CppArray: 0x00 klass, 0x08 monitor, 0x10 bounds, 0x18 max_length, 0x20 vector
    uint32_t len = *(uint32_t*)((uintptr_t)arrObj + 0x18);
    void** items = (void**)((uintptr_t)arrObj + 0x20);
    if (!items || len == 0 || len > 10000) return;

    for (uint32_t i = 0; i < len; i++) {
        void* tr = items[i];
        if (!tr) continue;

        NSString* nm = @"";
        if (g_MethodGetName) {
            void* s = p_runtime_invoke(g_MethodGetName, tr, NULL, &exc);
            if (s) nm = il2cppStringToNS(s);
        }
        // MLBB aktör isimleri: Hero / Player / Monster / Minion / Tower
        BOOL isTarget = ([nm containsString:@"Hero"] ||
                         [nm containsString:@"Player"] ||
                         [nm containsString:@"Monster"] ||
                         [nm containsString:@"Minion"] ||
                         [nm containsString:@"Tower"]);
        if (!isTarget) continue;
        if ([nm containsString:@"Camera"] || [nm containsString:@"UI"]) continue;

        void* posObj = p_runtime_invoke(g_MethodGetPos, tr, NULL, &exc);
        if (!posObj || exc) continue;
        Vec3 world = *(Vec3*)p_object_unbox(posObj);

        Vec3 scr;
        if (!worldToScreen(cam, world, &scr)) continue;
        if (scr.x < 0 || scr.y < 0 || scr.x > rect.size.width || scr.y > rect.size.height) continue;

        float w = 36.0f, h = 72.0f;
        CGRect box = CGRectMake(scr.x - w/2, scr.y - h, w, h);

        CGContextSetStrokeColorWithColor(ctx, [UIColor redColor].CGColor);
        CGContextSetLineWidth(ctx, 1.5f);
        CGContextStrokeRect(ctx, box);

        [nm drawAtPoint:CGPointMake(scr.x - 30, scr.y - h - 14)
         withAttributes:@{ NSFontAttributeName: [UIFont systemFontOfSize:10],
                           NSForegroundColorAttributeName: [UIColor whiteColor] }];
    }
}
@end

static UIWindow* gWin = nil;
static CADisplayLink* gLink = nil;

static void startOverlay(void) {
    if (gWin) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        CGRect scr = [UIScreen mainScreen].bounds;
        gWin = [[UIWindow alloc] initWithFrame:scr];
        gWin.windowLevel = UIWindowLevelAlert + 200;
        gWin.backgroundColor = [UIColor clearColor];
        gWin.rootViewController = [[UIViewController alloc] init];
        gWin.rootViewController.view.backgroundColor = [UIColor clearColor];

        LongESPView* v = [[LongESPView alloc] initWithFrame:scr];
        [gWin.rootViewController.view addSubview:v];
        gWin.hidden = NO;

        gLink = [CADisplayLink displayLinkWithTarget:v selector:@selector(setNeedsDisplay)];
        [gLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    });
}

__attribute__((constructor)) static void init_long_esp(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC),
                   dispatch_get_main_queue(), ^{
        resolveIl2Cpp();
        startOverlay();
    });
}
