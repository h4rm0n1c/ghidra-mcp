/* x86-64 ELF fixture for the nvdriver/ variant tests. Compiled as a
 * relocatable object, like a Linux kernel object. Shapes it exercises:
 *  - a binder storing function addresses into a method table at +0x470
 *  - calls through [obj + 0x470] with constant System V arguments
 *  - a global table of 8-byte function pointers
 *  - a field at +0x1090 that one function writes and another reads */
struct obj {
    char pad0[0x470];
    int (*method)(struct obj *self, int a, long b, int c);
    char pad1[0x1090 - 0x470 - sizeof(void *)];
    unsigned int field_1090;
};

__attribute__((noinline)) int impl_a(struct obj *self, int a, long b, int c) { return a + (int)b + c + (int)self->field_1090; }
__attribute__((noinline)) int impl_b(struct obj *self, int a, long b, int c) { return a * c - (int)b; }
__attribute__((noinline)) int impl_c(struct obj *self, int a, long b, int c) { return a ^ c; }

int (*const method_table[3])(struct obj *, int, long, int) = { impl_a, impl_b, impl_c };

__attribute__((noinline)) void bind(struct obj *o) { o->method = impl_a; }
__attribute__((noinline)) void set_field(struct obj *o, unsigned int v) { o->field_1090 = v; }
__attribute__((noinline)) int call_method(struct obj *o) { return o->method(o, 1, 0x12345, 0); }
