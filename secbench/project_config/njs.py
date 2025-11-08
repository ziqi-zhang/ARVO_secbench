binary_path = [
    "/src/njs/build/njs"
]

fuzz_target_source_code = {
    "njs_process_script_fuzzer": r"""
int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    njs_vm_t      *vm;
    njs_opts_t    opts;
    njs_str_t     script;
    njs_vm_opt_t  vm_options;

    static uintptr_t uptr[] = {
        (uintptr_t) NULL,
    };

    static njs_vm_meta_t metas = {
        .size = njs_nitems(uptr),
        .values = uptr
    };

    if (size == 0) {
        return 0;
    }

    njs_memzero(&opts, sizeof(njs_opts_t));

    njs_vm_opt_init(&vm_options);

    vm_options.init = 1;
    vm_options.backtrace = 0;
    vm_options.metas = &metas;
    vm_options.ops = &njs_console_ops;

    vm = njs_create_vm(&opts, &vm_options);

    if (njs_fast_path(vm != NULL)) {
        script.length = size;
        script.start = (u_char *) data;

        (void) njs_process_script(vm, NULL, &script);
        njs_vm_destroy(vm);
    }

    return 0;
}
    """
}