#include <stdio.h>
#include <windows.h>
struct Pair { int a; int b; }; static LONG CALLBACK veh(PEXCEPTION_POINTERS p) { (void)p; return EXCEPTION_CONTINUE_EXECUTION; } int hot(void); static int square(int x)
{
  int r = x * x;
  return r;
}

int main(void)
{
  int total = 0; if(getenv("DAP_EXAMPLE_HOT")) { total += hot() - 300000; } if(getenv("DAP_EXAMPLE_RAISE")) { AddVectoredExceptionHandler(1, veh); RaiseException(0xc0000094, 0, 0, 0); } if(getenv("DAP_EXAMPLE_STDIN")) { char b[64] = {0}; fgets(b, 64, stdin); printf("stdin=%s", b); fflush(stdout); } for(int w = 0; w < 1000 && getenv("DAP_EXAMPLE_WAIT"); w += 1) { Sleep(10); }
  for(int i = 1; i <= 3; i += 1)
  {
    total += square(i);
  }
  struct Pair pair = { 7, 8 };
  int arr[3] = { 10, 20, 30 };
  struct Pair *pp = &pair;
  printf("total=%d %d %d %d\n", total, pair.a, arr[0], pp->b);
  printf("env=%s\n", getenv("DAP_EXAMPLE_ENV") ? getenv("DAP_EXAMPLE_ENV") : "unset");
  struct FnHolder { int (*fn)(int); int (*null_fn)(int); int (*bad_fn)(int); void (WINAPI *ext_fn)(DWORD); };
  struct FnHolder fns = { square, NULL, (int (*)(int))(uintptr_t)0x1234, Sleep };
  (void)fns;
  return total == 14 ? 0 : 1;
}
