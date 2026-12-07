#include <EASTL/vector.h>
#include <EASTL/string.h>
#include <EASTL/hash_map.h>
#include <EASTL/map.h>
#include <EASTL/list.h>
#include <EASTL/unique_ptr.h>
#include <EASTL/array.h>
#include <stdio.h>
#include <stdlib.h>

void *operator new[](size_t size, const char *, int, unsigned, const char *, int) { return malloc(size); }
void *operator new[](size_t size, size_t, size_t, const char *, int, unsigned, const char *, int) { return malloc(size); }

int main()
{
  eastl::vector<int> numbers = { 1, 2, 3, 4, 5 };
  eastl::string small = "hello";
  eastl::string big = "a string that is definitely longer than the small string buffer";
  eastl::hash_map<eastl::string, int> table;
  table["one"] = 1;
  table["two"] = 2;
  table["three"] = 3;
  eastl::map<int, float> tree = { {1, 1.5f}, {2, 2.5f} };
  eastl::list<int> items = { 7, 8, 9 };
  eastl::array<int, 3> fixed = { 4, 5, 6 };
  eastl::pair<int, float> pr(3, 4.5f);
  eastl::unique_ptr<int> owned(new int(42));
  eastl::vector<eastl::string> names = { "ann", "bob" };
  printf("%d\n", (int)(numbers.size() + small.size() + big.size() + table.size() + tree.size() + items.size() + fixed.size() + names.size() + *owned));
  return pr.first == 3 ? 0 : 1;
}
