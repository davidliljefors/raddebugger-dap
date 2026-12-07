#ifndef DAPD_JSON_H
#define DAPD_JSON_H

////////////////////////////////
//~ Minimal JSON reader (arena allocated, enough for DAP requests)

typedef enum DJ_Kind
{
  DJ_Kind_Null,
  DJ_Kind_Bool,
  DJ_Kind_Num,
  DJ_Kind_Str,
  DJ_Kind_Arr,
  DJ_Kind_Obj,
}
DJ_Kind;

typedef struct DJ_Node DJ_Node;
struct DJ_Node
{
  DJ_Node *next;
  DJ_Node *first;
  DJ_Node *last;
  DJ_Kind kind;
  String8 key;
  String8 str;
  F64 num;
  B32 b;
};

typedef struct DJ_Parser DJ_Parser;
struct DJ_Parser
{
  Arena *arena;
  U8 *p;
  U8 *end;
  B32 error;
};

internal U8
dj_peek(DJ_Parser *ps)
{
  return ps->p < ps->end ? *ps->p : 0;
}

internal void
dj_skip_ws(DJ_Parser *ps)
{
  while(ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
  {
    ps->p += 1;
  }
}

internal U32
dj_hex4(U8 *p)
{
  U32 v = 0;
  for(int i = 0; i < 4; i += 1)
  {
    U8 c = p[i];
    v <<= 4;
    if(c >= '0' && c <= '9')      { v |= c - '0'; }
    else if(c >= 'a' && c <= 'f') { v |= c - 'a' + 10; }
    else if(c >= 'A' && c <= 'F') { v |= c - 'A' + 10; }
  }
  return v;
}

internal String8
dj_parse_string(DJ_Parser *ps)
{
  String8 result = {0};
  ps->p += 1;
  U8 *scan = ps->p;
  while(scan < ps->end && *scan != '"')
  {
    scan += (*scan == '\\') ? 2 : 1;
  }
  if(scan >= ps->end)
  {
    ps->error = 1;
    return result;
  }
  U8 *buf = push_array_no_zero(ps->arena, U8, (U64)(scan - ps->p) + 1);
  U64 n = 0;
  while(ps->p < scan)
  {
    U8 c = *ps->p++;
    if(c != '\\')
    {
      buf[n++] = c;
      continue;
    }
    U8 e = *ps->p++;
    switch(e)
    {
      case 'n': buf[n++] = '\n'; break;
      case 't': buf[n++] = '\t'; break;
      case 'r': buf[n++] = '\r'; break;
      case 'b': buf[n++] = '\b'; break;
      case 'f': buf[n++] = '\f'; break;
      case 'u':
      {
        if(ps->p + 4 > scan) { ps->error = 1; return result; }
        U32 cp = dj_hex4(ps->p);
        ps->p += 4;
        if(cp >= 0xD800 && cp < 0xDC00 && ps->p + 6 <= scan && ps->p[0] == '\\' && ps->p[1] == 'u')
        {
          U32 lo = dj_hex4(ps->p + 2);
          cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
          ps->p += 6;
        }
        if(cp < 0x80)         { buf[n++] = (U8)cp; }
        else if(cp < 0x800)   { buf[n++] = (U8)(0xC0 | (cp >> 6)); buf[n++] = (U8)(0x80 | (cp & 0x3F)); }
        else if(cp < 0x10000) { buf[n++] = (U8)(0xE0 | (cp >> 12)); buf[n++] = (U8)(0x80 | ((cp >> 6) & 0x3F)); buf[n++] = (U8)(0x80 | (cp & 0x3F)); }
        else                  { buf[n++] = (U8)(0xF0 | (cp >> 18)); buf[n++] = (U8)(0x80 | ((cp >> 12) & 0x3F)); buf[n++] = (U8)(0x80 | ((cp >> 6) & 0x3F)); buf[n++] = (U8)(0x80 | (cp & 0x3F)); }
      }break;
      default: buf[n++] = e; break;
    }
  }
  ps->p = scan + 1;
  buf[n] = 0;
  result = str8(buf, n);
  return result;
}

internal DJ_Node *
dj_parse_value(DJ_Parser *ps, int depth)
{
  DJ_Node *n = push_array(ps->arena, DJ_Node, 1);
  dj_skip_ws(ps);
  if(ps->p >= ps->end || depth > 64)
  {
    ps->error = 1;
    return n;
  }
  U8 c = *ps->p;
  if(c == '{' || c == '[')
  {
    U8 close = (c == '{') ? '}' : ']';
    n->kind = (c == '{') ? DJ_Kind_Obj : DJ_Kind_Arr;
    ps->p += 1;
    dj_skip_ws(ps);
    if(dj_peek(ps) == close)
    {
      ps->p += 1;
      return n;
    }
    for(;;)
    {
      String8 key = {0};
      dj_skip_ws(ps);
      if(c == '{')
      {
        if(dj_peek(ps) != '"') { ps->error = 1; return n; }
        key = dj_parse_string(ps);
        dj_skip_ws(ps);
        if(ps->error || dj_peek(ps) != ':') { ps->error = 1; return n; }
        ps->p += 1;
      }
      DJ_Node *v = dj_parse_value(ps, depth + 1);
      if(ps->error) { return n; }
      v->key = key;
      if(n->last != 0) { n->last->next = v; } else { n->first = v; }
      n->last = v;
      dj_skip_ws(ps);
      U8 d = dj_peek(ps);
      ps->p += (ps->p < ps->end);
      if(d == ',') { continue; }
      if(d == close) { break; }
      ps->error = 1;
      return n;
    }
  }
  else if(c == '"')
  {
    n->kind = DJ_Kind_Str;
    n->str = dj_parse_string(ps);
  }
  else if(c == 't' || c == 'f' || c == 'n')
  {
    String8 rest = str8(ps->p, (U64)(ps->end - ps->p));
    if(str8_match(str8_prefix(rest, 4), s("true"), 0))       { n->kind = DJ_Kind_Bool; n->b = 1; ps->p += 4; }
    else if(str8_match(str8_prefix(rest, 5), s("false"), 0)) { n->kind = DJ_Kind_Bool; ps->p += 5; }
    else if(str8_match(str8_prefix(rest, 4), s("null"), 0))  { n->kind = DJ_Kind_Null; ps->p += 4; }
    else                                                     { ps->error = 1; }
  }
  else
  {
    char tmp[64];
    U64 len = 0;
    while(ps->p < ps->end && len < sizeof(tmp) - 1 && (*ps->p == '-' || *ps->p == '+' || *ps->p == '.' || *ps->p == 'e' || *ps->p == 'E' || (*ps->p >= '0' && *ps->p <= '9')))
    {
      tmp[len++] = (char)*ps->p++;
    }
    tmp[len] = 0;
    if(len == 0) { ps->error = 1; return n; }
    n->kind = DJ_Kind_Num;
    n->num = strtod(tmp, 0);
  }
  return n;
}

internal DJ_Node *
dj_parse(Arena *arena, String8 text)
{
  DJ_Parser ps = {arena, text.str, text.str + text.size, 0};
  DJ_Node *root = dj_parse_value(&ps, 0);
  return ps.error ? 0 : root;
}

internal DJ_Node *
dj_get(DJ_Node *obj, char *key)
{
  if(obj == 0 || obj->kind != DJ_Kind_Obj) { return 0; }
  String8 k = str8_cstring(key);
  for(DJ_Node *c = obj->first; c != 0; c = c->next)
  {
    if(str8_match(c->key, k, 0)) { return c; }
  }
  return 0;
}

internal String8
dj_str(DJ_Node *obj, char *key)
{
  DJ_Node *n = dj_get(obj, key);
  return (n != 0 && n->kind == DJ_Kind_Str) ? n->str : str8_zero();
}

internal U64
dj_u64(DJ_Node *obj, char *key, U64 fallback)
{
  DJ_Node *n = dj_get(obj, key);
  return (n != 0 && n->kind == DJ_Kind_Num && n->num >= 0) ? (U64)n->num : fallback;
}

internal S64
dj_s64(DJ_Node *obj, char *key, S64 fallback)
{
  DJ_Node *n = dj_get(obj, key);
  return (n != 0 && n->kind == DJ_Kind_Num) ? (S64)n->num : fallback;
}

internal B32
dj_bool(DJ_Node *obj, char *key, B32 fallback)
{
  DJ_Node *n = dj_get(obj, key);
  return (n != 0 && n->kind == DJ_Kind_Bool) ? n->b : fallback;
}

#endif
