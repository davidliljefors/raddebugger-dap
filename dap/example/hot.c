static int bump(int x)
{
  return x + 1;
}

int hot(void)
{
  int acc = 0;
  for(int k = 0; k < 300000; k += 1) { acc = bump(acc); }
  return acc;
}
