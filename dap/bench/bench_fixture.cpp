#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct BenchItem {
    int32_t id;
    float x;
    float y;
};

struct BenchVec {
    BenchItem *data;
    int32_t count;
};

struct BenchNode {
    int32_t value;
    BenchNode *next;
};

struct BenchList {
    BenchNode *head;
    int32_t count;
};

static volatile int32_t g_sink = 0;

static void bench_step(void) {
    int32_t a0 = 1, a1 = 2, a2 = 3, a3 = 4, a4 = 5;
    int32_t b0 = 6, b1 = 7, b2 = 8, b3 = 9, b4 = 10;
    int32_t c0 = 11, c1 = 12, c2 = 13, c3 = 14, c4 = 15;
    int32_t d0 = 16, d1 = 17, d2 = 18, d3 = 19, d4 = 20;
    BenchItem items[4] = {{1, 1.5f, 2.5f}, {2, 3.5f, 4.5f}, {3, 5.5f, 6.5f}, {4, 7.5f, 8.5f}};
    BenchVec vec = {items, 4};
    int32_t acc = 0;
    for (int32_t i = 0; i < 120; ++i) {
        acc += a0 + a1 + a2 + a3 + a4; // BENCH_STEP_LINE
        acc += b0 + b1 + b2 + b3 + b4;
        acc += c0 + c1 + c2 + c3 + c4;
        acc += d0 + d1 + d2 + d3 + d4;
        acc += vec.count + i;
    }
    g_sink = acc;
}

__declspec(noinline) static int32_t bench_recurse(int32_t depth, int32_t seed) {
    int32_t local_a = depth * 3 + seed;
    int32_t local_b = depth ^ 0x55aa;
    int32_t local_c = local_a - local_b;
    if (depth <= 1) {
        g_sink = local_c; // BENCH_STACK_LINE
        return local_c;
    }
    return bench_recurse(depth - 1, local_a & 0xff) + 1;
}

static void bench_big_stack(int32_t depth) {
    g_sink = bench_recurse(depth, 7);
}

static void bench_big_array(void) {
    const int32_t N = 250000;
    BenchItem *buf = (BenchItem *)malloc(sizeof(BenchItem) * N);
    for (int32_t i = 0; i < N; ++i) {
        buf[i].id = i;
        buf[i].x = (float)i * 0.5f;
        buf[i].y = (float)i * 1.5f;
    }
    BenchVec big_vec = {buf, N};
    static BenchItem raw_arr[4096];
    for (int32_t i = 0; i < 4096; ++i) {
        raw_arr[i] = buf[i];
    }
    g_sink = big_vec.data[N - 1].id + raw_arr[0].id; // BENCH_ARRAY_LINE
    free(buf);
}

static void bench_big_natvis(void) {
    const int32_t N = 10000;
    BenchItem *buf = (BenchItem *)malloc(sizeof(BenchItem) * N);
    for (int32_t i = 0; i < N; ++i) {
        buf[i].id = i;
        buf[i].x = (float)i;
        buf[i].y = (float)(i * 2);
    }
    BenchVec nv_vec = {buf, N};

    const int32_t LN = 1000;
    BenchNode *nodes = (BenchNode *)malloc(sizeof(BenchNode) * LN);
    for (int32_t i = 0; i < LN; ++i) {
        nodes[i].value = i * 10;
        nodes[i].next = (i + 1 < LN) ? &nodes[i + 1] : NULL;
    }
    BenchList nv_list = {nodes, LN};
    BenchItem v0 = buf[0], v1 = buf[1], v2 = buf[2], v3 = buf[3], v4 = buf[4];
    BenchItem v5 = buf[5], v6 = buf[6], v7 = buf[7], v8 = buf[8], v9 = buf[9];
    g_sink = nv_vec.count + nv_list.count + v0.id + v1.id + v2.id + v3.id + v4.id + v5.id + v6.id + v7.id + v8.id + v9.id; // BENCH_NATVIS_LINE
    free(nodes);
    free(buf);
}

struct WorkerCtx {
    HANDLE ready_sem;
    HANDLE stop_ev;
    int32_t group;
};

__declspec(noinline) static void worker_leaf_0(WorkerCtx *c) { ReleaseSemaphore(c->ready_sem, 1, NULL); WaitForSingleObject(c->stop_ev, INFINITE); }
__declspec(noinline) static void worker_leaf_1(WorkerCtx *c) { ReleaseSemaphore(c->ready_sem, 1, NULL); WaitForSingleObject(c->stop_ev, INFINITE); }
__declspec(noinline) static void worker_leaf_2(WorkerCtx *c) { ReleaseSemaphore(c->ready_sem, 1, NULL); WaitForSingleObject(c->stop_ev, INFINITE); }
__declspec(noinline) static void worker_leaf_3(WorkerCtx *c) { ReleaseSemaphore(c->ready_sem, 1, NULL); WaitForSingleObject(c->stop_ev, INFINITE); }

__declspec(noinline) static void worker_depth(WorkerCtx *c, int32_t depth) {
    volatile int32_t pad = depth;
    if (depth > 0) {
        worker_depth(c, depth - 1);
        g_sink = pad;
        return;
    }
    switch (c->group & 3) {
        case 0: worker_leaf_0(c); break;
        case 1: worker_leaf_1(c); break;
        case 2: worker_leaf_2(c); break;
        default: worker_leaf_3(c); break;
    }
}

static DWORD WINAPI worker_main(LPVOID param) {
    WorkerCtx *c = (WorkerCtx *)param;
    worker_depth(c, 16);
    return 0;
}

static void bench_parallel_stacks(int32_t thread_count) {
    if (thread_count > 512) thread_count = 512;
    HANDLE ready_sem = CreateSemaphoreA(NULL, 0, thread_count, NULL);
    HANDLE stop_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE *threads = (HANDLE *)malloc(sizeof(HANDLE) * thread_count);
    WorkerCtx *ctxs = (WorkerCtx *)malloc(sizeof(WorkerCtx) * thread_count);
    for (int32_t i = 0; i < thread_count; ++i) {
        ctxs[i].ready_sem = ready_sem;
        ctxs[i].stop_ev = stop_ev;
        ctxs[i].group = i & 3;
        threads[i] = CreateThread(NULL, 64 * 1024, worker_main, &ctxs[i], 0, NULL);
    }
    for (int32_t i = 0; i < thread_count; ++i) {
        WaitForSingleObject(ready_sem, INFINITE);
    }
    g_sink = thread_count; // BENCH_THREADS_LINE
    SetEvent(stop_ev);
    for (int32_t i = 0; i < thread_count; ++i) {
        WaitForSingleObject(threads[i], INFINITE);
        CloseHandle(threads[i]);
    }
    CloseHandle(ready_sem);
    CloseHandle(stop_ev);
    free(ctxs);
    free(threads);
}

static void bench_cond_bp(int32_t iters) {
    int32_t sum = 0;
    for (int32_t i = 0; i < iters; ++i) {
        sum += i; // BENCH_COND_LINE
    }
    g_sink = sum;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "step";
    int32_t param = argc > 2 ? atoi(argv[2]) : 0;
    if (strcmp(mode, "step") == 0) {
        bench_step();
    } else if (strcmp(mode, "big_stack") == 0) {
        bench_big_stack(param > 0 ? param : 1500);
    } else if (strcmp(mode, "big_array") == 0) {
        bench_big_array();
    } else if (strcmp(mode, "big_natvis") == 0) {
        bench_big_natvis();
    } else if (strcmp(mode, "parallel_stacks") == 0) {
        bench_parallel_stacks(param > 0 ? param : 128);
    } else if (strcmp(mode, "cond_bp") == 0) {
        bench_cond_bp(param > 0 ? param : 5000);
    }
    return (int)(g_sink & 0);
}
