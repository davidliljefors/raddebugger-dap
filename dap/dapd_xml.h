// Minimal XML reader (elements, attributes, text, CDATA, entities). Used by the natvis loader.

#ifndef DAPD_XML_H
#define DAPD_XML_H

////////////////////////////////
//~ XML

typedef struct DX_Attr DX_Attr;
struct DX_Attr
{
  DX_Attr *next;
  String8 key;
  String8 val;
};

typedef struct DX_Node DX_Node;
struct DX_Node
{
  DX_Node *first;
  DX_Node *last;
  DX_Node *next;
  DX_Node *parent;
  String8 tag;
  String8 text;
  DX_Attr *attrs;
  U32 line;
  U32 col;
};

typedef struct DX_Diag DX_Diag;
struct DX_Diag
{
  DX_Diag *next;
  U32 line;
  U32 col;
  String8 severity;
  String8 message;
};

typedef struct DX_DiagList DX_DiagList;
struct DX_DiagList
{
  DX_Diag *first;
  DX_Diag *last;
  U64 count;
};

typedef struct DX_LineCursor DX_LineCursor;
struct DX_LineCursor
{
  U64 off;
  U32 line;
  U32 col;
};

// Offsets must be non-decreasing across calls on the same cursor.
internal void
dx_line_cursor_advance(DX_LineCursor *c, String8 src, U64 off)
{
  U64 limit = Min(off, src.size);
  for(U64 k = c->off; k < limit; k += 1)
  {
    if(src.str[k] == '\n') { c->line += 1; c->col = 1; }
    else { c->col += 1; }
  }
  c->off = Max(c->off, limit);
}

internal void
dx_line_col_from_offset(String8 src, U64 off, U32 *line_out, U32 *col_out)
{
  DX_LineCursor c = {0, 1, 1};
  dx_line_cursor_advance(&c, src, off);
  *line_out = c.line;
  *col_out = c.col;
}

internal void
dx_diag_push(Arena *arena, DX_DiagList *list, String8 src, U64 off, String8 severity, String8 message)
{
  if(list == 0) { return; }
  DX_Diag *d = push_array(arena, DX_Diag, 1);
  dx_line_col_from_offset(src, off, &d->line, &d->col);
  d->severity = severity;
  d->message = message;
  if(list->last != 0) { list->last->next = d; } else { list->first = d; }
  list->last = d;
  list->count += 1;
}

internal B32
dx_is_space(U8 c)
{
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

internal String8
dx_trim(String8 str)
{
  U64 lo = 0;
  U64 hi = str.size;
  while(lo < hi && dx_is_space(str.str[lo])) { lo += 1; }
  while(hi > lo && dx_is_space(str.str[hi-1])) { hi -= 1; }
  return str8(str.str + lo, hi - lo);
}

internal B32
dx_starts_with(String8 str, char *prefix)
{
  String8 p = str8_cstring(prefix);
  return str.size >= p.size && MemoryMatch(str.str, p.str, p.size);
}

internal U64
dx_find(String8 str, U64 from, char *needle)
{
  return str8_find_needle(str, from, str8_cstring(needle), 0);
}

internal String8
dx_unescape(Arena *arena, String8 str)
{
  if(dx_find(str, 0, "&") >= str.size) { return str; }
  String8List out = {0};
  U64 i = 0;
  while(i < str.size)
  {
    if(str.str[i] == '&')
    {
      U64 semi = dx_find(str, i, ";");
      String8 ent = semi < str.size ? str8_substr(str, r1u64(i+1, semi)) : str8_zero();
      String8 rep = str8_zero();
      if(str8_match(ent, str8_lit("lt"), 0)) { rep = str8_lit("<"); }
      else if(str8_match(ent, str8_lit("gt"), 0)) { rep = str8_lit(">"); }
      else if(str8_match(ent, str8_lit("amp"), 0)) { rep = str8_lit("&"); }
      else if(str8_match(ent, str8_lit("quot"), 0)) { rep = str8_lit("\""); }
      else if(str8_match(ent, str8_lit("apos"), 0)) { rep = str8_lit("'"); }
      if(rep.size != 0)
      {
        str8_list_push(arena, &out, rep);
        i = semi + 1;
        continue;
      }
    }
    str8_list_push(arena, &out, str8(str.str + i, 1));
    i += 1;
  }
  return str8_list_join(arena, &out, 0);
}

internal DX_Node *
dx_parse_ex(Arena *arena, String8 src, DX_DiagList *diags)
{
  DX_Node *root = push_array(arena, DX_Node, 1);
  DX_Node *cur = root;
  DX_LineCursor line_cursor = {0, 1, 1};
  U64 i = 0;
  while(i < src.size)
  {
    if(src.str[i] != '<')
    {
      U64 j = i;
      while(j < src.size && src.str[j] != '<') { j += 1; }
      String8 piece = dx_unescape(arena, str8_substr(src, r1u64(i, j)));
      cur->text = cur->text.size ? push_str8_cat(arena, cur->text, piece) : piece;
      i = j;
      continue;
    }
    U64 tag_off = i;
    String8 rest = str8_skip(src, i);
    if(dx_starts_with(rest, "<!--"))
    {
      U64 e = dx_find(src, i, "-->");
      if(e >= src.size) { dx_diag_push(arena, diags, src, tag_off, str8_lit("error"), str8_lit("Unterminated XML comment")); }
      i = e < src.size ? e + 3 : src.size;
      continue;
    }
    if(dx_starts_with(rest, "<?"))
    {
      U64 e = dx_find(src, i, "?>");
      i = e < src.size ? e + 2 : src.size;
      continue;
    }
    if(dx_starts_with(rest, "<![CDATA["))
    {
      U64 e = dx_find(src, i, "]]>");
      if(e >= src.size) { dx_diag_push(arena, diags, src, tag_off, str8_lit("error"), str8_lit("Unterminated CDATA section")); }
      U64 end = e < src.size ? e : src.size;
      String8 piece = str8_substr(src, r1u64(i + 9, end));
      cur->text = cur->text.size ? push_str8_cat(arena, cur->text, piece) : piece;
      i = e < src.size ? e + 3 : src.size;
      continue;
    }
    if(i + 1 < src.size && src.str[i+1] == '/')
    {
      U64 e = dx_find(src, i, ">");
      String8 close_name = dx_trim(str8_substr(src, r1u64(i + 2, e < src.size ? e : src.size)));
      i = e < src.size ? e + 1 : src.size;
      if(cur == root)
      {
        dx_diag_push(arena, diags, src, tag_off, str8_lit("error"),
                     push_str8f(arena, "Unexpected closing tag </%S>", close_name));
      }
      else if(!str8_match(cur->tag, close_name, 0))
      {
        dx_diag_push(arena, diags, src, tag_off, str8_lit("error"),
                     push_str8f(arena, "Mismatched closing tag </%S> for <%S>", close_name, cur->tag));
        cur = cur->parent;
      }
      else
      {
        cur = cur->parent;
      }
      continue;
    }
    i += 1;
    U64 name_start = i;
    while(i < src.size && !dx_is_space(src.str[i]) && src.str[i] != '/' && src.str[i] != '>') { i += 1; }
    DX_Node *node = push_array(arena, DX_Node, 1);
    node->tag = push_str8_copy(arena, str8_substr(src, r1u64(name_start, i)));
    dx_line_cursor_advance(&line_cursor, src, tag_off);
    node->line = line_cursor.line;
    node->col = line_cursor.col;
    node->parent = cur;
    if(cur->last != 0) { cur->last->next = node; } else { cur->first = node; }
    cur->last = node;
    B32 self_close = 0;
    B32 closed_gt = 0;
    DX_Attr *last_attr = 0;
    while(i < src.size)
    {
      while(i < src.size && dx_is_space(src.str[i])) { i += 1; }
      if(i >= src.size) { break; }
      if(src.str[i] == '/') { self_close = 1; i += 1; continue; }
      if(src.str[i] == '>') { i += 1; closed_gt = 1; break; }
      U64 key_start = i;
      while(i < src.size && !dx_is_space(src.str[i]) && src.str[i] != '=' && src.str[i] != '>' && src.str[i] != '/') { i += 1; }
      String8 key = str8_substr(src, r1u64(key_start, i));
      while(i < src.size && dx_is_space(src.str[i])) { i += 1; }
      String8 val = str8_zero();
      if(i < src.size && src.str[i] == '=')
      {
        i += 1;
        while(i < src.size && dx_is_space(src.str[i])) { i += 1; }
        if(i < src.size && (src.str[i] == '"' || src.str[i] == '\''))
        {
          U8 quote = src.str[i];
          U64 q_off = i;
          U64 vs = i + 1;
          i = vs;
          while(i < src.size && src.str[i] != quote) { i += 1; }
          if(i >= src.size)
          {
            dx_diag_push(arena, diags, src, q_off, str8_lit("error"),
                         push_str8f(arena, "Unterminated attribute value for '%S'", key));
          }
          val = dx_unescape(arena, str8_substr(src, r1u64(vs, i)));
          if(i < src.size) { i += 1; }
        }
      }
      if(key.size != 0)
      {
        DX_Attr *a = push_array(arena, DX_Attr, 1);
        a->key = push_str8_copy(arena, key);
        a->val = push_str8_copy(arena, val);
        if(last_attr != 0) { last_attr->next = a; } else { node->attrs = a; }
        last_attr = a;
      }
    }
    if(!closed_gt)
    {
      dx_diag_push(arena, diags, src, tag_off, str8_lit("error"),
                   push_str8f(arena, "Unclosed opening tag <%S>", node->tag));
    }
    if(!self_close) { cur = node; }
  }
  if(cur != root)
  {
    dx_diag_push(arena, diags, src, src.size, str8_lit("error"),
                 push_str8f(arena, "Unclosed tag <%S> opened at line %u", cur->tag, cur->line));
  }
  return root;
}

internal DX_Node *
dx_parse(Arena *arena, String8 src)
{
  return dx_parse_ex(arena, src, 0);
}

internal B32
dx_attr_get(DX_Node *node, char *key, String8 *out)
{
  String8 k = str8_cstring(key);
  for(DX_Attr *a = node->attrs; a != 0; a = a->next)
  {
    if(str8_match(a->key, k, 0)) { *out = a->val; return 1; }
  }
  return 0;
}

internal String8
dx_attr(DX_Node *node, char *key)
{
  String8 v = str8_zero();
  dx_attr_get(node, key, &v);
  return v;
}

internal DX_Node *
dx_child(DX_Node *node, char *tag)
{
  String8 t = str8_cstring(tag);
  for(DX_Node *c = node->first; c != 0; c = c->next)
  {
    if(str8_match(c->tag, t, 0)) { return c; }
  }
  return 0;
}

internal B32
dx_tag_is(DX_Node *node, char *tag)
{
  return str8_match(node->tag, str8_cstring(tag), 0);
}

////////////////////////////////
#endif // DAPD_XML_H
