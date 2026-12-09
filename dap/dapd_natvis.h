// natvis support: parses .natvis files and interprets their DisplayString / Expand
// definitions on top of the RAD expression evaluator. Included from dapd_main.c
// after the inspection layer, so it can use dapd_inspect and dapd_value_string.

#ifndef DAPD_NATVIS_H
#define DAPD_NATVIS_H

#include "dapd_xml.h"

internal String8 dapd_value_string_ex(Arena *arena, E_Eval eval, B32 disable_addr);
internal String8 dapd_value_string(Arena *arena, E_Eval eval);
internal void dapd_numeric_from_eval(E_Eval eval, S64 *i_out, F64 *f_out, B32 *is_float_out);
internal B32 dapd_eval_has_error(E_Eval eval);

#define NV_MAX_CAPS 8
#define NV_MAX_VARS 16
#define NV_MAX_DEPTH 4
#define NV_MAX_LOOP 200000

//~ Identifiers

internal B32
nv_is_ident_start(U8 c)
{
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

internal B32
nv_is_ident(U8 c)
{
  return nv_is_ident_start(c) || (c >= '0' && c <= '9');
}

////////////////////////////////
//~ Type Registry & Indexed Cache

#define NV_BUCKET_COUNT 4096
#define NV_CACHE_COUNT  4096

typedef struct NvType NvType;
struct NvType
{
  NvType *next;
  NvType *bucket_next;
  String8 pattern;
  String8 base_prefix;
  U64 prefix_hash;
  DX_Node *node;
  S32 priority;
  U64 source_id;
  B32 disabled;
};

typedef struct NvMatch NvMatch;
struct NvMatch
{
  NvType *type;
  String8 caps[NV_MAX_CAPS];
  U64 cap_count;
};

typedef struct NvCacheEntry NvCacheEntry;
struct NvCacheEntry
{
  U64 gen;
  E_TypeKey key;
  B32 matched;
  NvMatch match;
};

global Arena *nv_arena = 0;
global Arena *nv_cache_arena = 0;
global NvType *nv_first = 0;
global NvType *nv_last = 0;
global NvType *nv_buckets[NV_BUCKET_COUNT];
global NvType *nv_wildcard_first = 0;
global NvCacheEntry nv_cache[NV_CACHE_COUNT];
global U64 nv_gen = 1;
global U64 nv_cache_hits = 0;
global U64 nv_cache_misses = 0;
global U64 nv_type_count = 0;
global U64 nv_file_count = 0;

internal void
nv_cache_invalidate(void)
{
  nv_gen += 1;
  if(nv_gen == 0) { nv_gen = 1; }
  if(nv_cache_arena != 0) { arena_clear(nv_cache_arena); }
}

internal F64
nv_cache_hit_rate(void)
{
  U64 total = nv_cache_hits + nv_cache_misses;
  return total > 0 ? (F64)nv_cache_hits / (F64)total : 0.0;
}

internal String8
nv_base_prefix(String8 norm)
{
  U64 i = 0;
  while(i < norm.size && norm.str[i] != '<' && norm.str[i] != '*') { i += 1; }
  return str8_prefix(norm, i);
}

// removes spaces next to punctuation, so `A<B, C >` and `A<B,C>` compare equal. When `raw_off` is given (size+1
// entries) it receives, for each output byte, its offset in `str`, so captures can be mapped back to the PDB's
// exact spelling - type lookups by name are whitespace-sensitive.
internal String8
nv_norm_mapped(Arena *arena, String8 str, U64 *raw_off)
{
  U8 *buf = push_array(arena, U8, str.size);
  U64 out_len = 0;
  for(U64 i = 0; i < str.size; i += 1)
  {
    U8 c = str.str[i];
    if(c == ' ')
    {
      U8 prev = i > 0 ? str.str[i-1] : ' ';
      U8 next = i + 1 < str.size ? str.str[i+1] : ' ';
      B32 prev_punct = (prev == '<' || prev == '>' || prev == ',' || prev == '*' || prev == '&' || prev == ':' || prev == '(' || prev == ')' || prev == ' ');
      B32 next_punct = (next == '<' || next == '>' || next == ',' || next == '*' || next == '&' || next == ':' || next == '(' || next == ')' || next == ' ');
      if(prev_punct || next_punct) { continue; }
    }
    if(raw_off != 0) { raw_off[out_len] = i; }
    buf[out_len++] = c;
  }
  if(raw_off != 0) { raw_off[out_len] = str.size; }
  return str8(buf, out_len);
}

internal String8
nv_norm(Arena *arena, String8 str)
{
  return nv_norm_mapped(arena, str, 0);
}

internal void
nv_rebuild_index(void)
{
  MemoryZeroArray(nv_buckets);
  nv_wildcard_first = 0;
  for(NvType *t = nv_first; t != 0; t = t->next)
  {
    t->bucket_next = 0;
    if(t->disabled) { continue; }
    if(t->base_prefix.size == 0)
    {
      t->bucket_next = nv_wildcard_first;
      nv_wildcard_first = t;
    }
    else
    {
      U64 slot = t->prefix_hash & (NV_BUCKET_COUNT - 1);
      t->bucket_next = nv_buckets[slot];
      nv_buckets[slot] = t;
    }
  }
  nv_cache_invalidate();
}

internal void
nv_register_with_source(String8 pattern, DX_Node *node, U64 source_id, S32 priority_override, B32 has_priority_override)
{
  NvType *t = push_array(nv_arena, NvType, 1);
  t->pattern = nv_norm(nv_arena, pattern);
  t->base_prefix = nv_base_prefix(t->pattern);
  t->prefix_hash = t->base_prefix.size != 0 ? u64_hash_from_str8(t->base_prefix) : 0;
  t->node = node;
  t->source_id = source_id;
  if(has_priority_override)
  {
    t->priority = priority_override;
  }
  else
  {
    String8 pr = dx_attr(node, "Priority");
    t->priority = str8_match(pr, str8_lit("Low"), StringMatchFlag_CaseInsensitive) ? -1 :
                  str8_match(pr, str8_lit("MediumLow"), StringMatchFlag_CaseInsensitive) ? 0 :
                  str8_match(pr, str8_lit("Medium"), StringMatchFlag_CaseInsensitive) ? 1 :
                  str8_match(pr, str8_lit("MediumHigh"), StringMatchFlag_CaseInsensitive) ? 2 :
                  str8_match(pr, str8_lit("High"), StringMatchFlag_CaseInsensitive) ? 3 : 0;
  }
  if(nv_last != 0) { nv_last->next = t; } else { nv_first = t; }
  nv_last = t;
  if(t->base_prefix.size == 0)
  {
    t->bucket_next = nv_wildcard_first;
    nv_wildcard_first = t;
  }
  else
  {
    U64 slot = t->prefix_hash & (NV_BUCKET_COUNT - 1);
    t->bucket_next = nv_buckets[slot];
    nv_buckets[slot] = t;
  }
  nv_type_count += 1;
}

internal void
nv_register(String8 pattern, DX_Node *node)
{
  nv_register_with_source(pattern, node, 0, 0, 0);
}

global U64 nv_text_hashes[256];
global U64 nv_text_hash_count = 0;

// identical files (e.g. embedded in several modules) are only loaded once
typedef struct NvSource NvSource;
struct NvSource
{
  U64 id_num;
  String8 id;
  String8 kind;
  U64 hash;
  U64 type_count;
  U64 diag_count;
  B32 enabled;
  B32 removed;
  DenseTime last_mtime;
  S32 priority_override;
  B32 has_priority_override;
};

global NvSource nv_sources[256];
global U64 nv_source_count = 0;
global U64 nv_next_source_id = 1;

internal S32
nv_priority_parse(String8 p, B32 *ok_out)
{
  if(str8_match(p, str8_lit("Low"), StringMatchFlag_CaseInsensitive))        { if(ok_out) *ok_out = 1; return 1; }
  if(str8_match(p, str8_lit("MediumLow"), StringMatchFlag_CaseInsensitive))  { if(ok_out) *ok_out = 1; return 2; }
  if(str8_match(p, str8_lit("Medium"), StringMatchFlag_CaseInsensitive))     { if(ok_out) *ok_out = 1; return 3; }
  if(str8_match(p, str8_lit("MediumHigh"), StringMatchFlag_CaseInsensitive)) { if(ok_out) *ok_out = 1; return 4; }
  if(str8_match(p, str8_lit("High"), StringMatchFlag_CaseInsensitive))       { if(ok_out) *ok_out = 1; return 5; }
  if(ok_out) { *ok_out = 0; }
  return 3;
}

internal NvSource *
nv_find_source(String8 id)
{
  for(U64 i = 0; i < nv_source_count; i += 1)
  {
    if(!nv_sources[i].removed && str8_match(nv_sources[i].id, id, StringMatchFlag_CaseInsensitive))
    {
      return &nv_sources[i];
    }
  }
  return 0;
}

internal void
nv_disable_source_rules(U64 source_id)
{
  for(NvType *t = nv_first; t != 0; t = t->next)
  {
    if(t->source_id == source_id) { t->disabled = 1; }
  }
}

internal B32
nv_unload_source(String8 id)
{
  NvSource *src = nv_find_source(id);
  if(src == 0) { return 0; }
  nv_disable_source_rules(src->id_num);
  src->removed = 1;
  src->enabled = 0;
  nv_rebuild_index();
  return 1;
}

internal B32
nv_load_source(Arena *diag_arena, String8 id, String8 kind, String8 text,
               S32 prio_override, B32 has_prio_override,
               DX_DiagList *diags_out, NvSource **src_out)
{
  if(nv_arena == 0) { nv_arena = arena_alloc(); }
  NvSource *src = nv_find_source(id);
  B32 replacing = (src != 0);
  if(src != 0)
  {
    nv_disable_source_rules(src->id_num);
  }
  else
  {
    for(U64 i = 0; i < nv_source_count; i += 1)
    {
      if(nv_sources[i].removed) { src = &nv_sources[i]; break; }
    }
    if(src == 0 && nv_source_count < ArrayCount(nv_sources))
    {
      src = &nv_sources[nv_source_count++];
    }
    if(src == 0) { return 0; }
    MemoryZeroStruct(src);
    src->id_num = nv_next_source_id++;
    src->id = push_str8_copy(nv_arena, id);
    src->kind = push_str8_copy(nv_arena, kind);
  }
  src->removed = 0;
  src->enabled = 1;
  src->hash = u64_hash_from_str8(text);
  src->priority_override = prio_override;
  src->has_priority_override = has_prio_override;
  if(str8_match(kind, str8_lit("file"), 0))
  {
    FileProperties props = properties_from_file_path(id);
    src->last_mtime = props.modified;
  }

  String8 owned = push_str8_copy(nv_arena, text);
  DX_DiagList local_diags = {0};
  DX_DiagList *diags = diags_out ? diags_out : &local_diags;
  Arena *da = diag_arena ? diag_arena : nv_arena;
  DX_Node *root = dx_parse_ex(nv_arena, owned, diags);
  U64 added_types = 0;
  B32 saw_auto_vis = 0;
  for(DX_Node *vis = root->first; vis != 0; vis = vis->next)
  {
    if(!dx_tag_is(vis, "AutoVisualizer")) { continue; }
    saw_auto_vis = 1;
    for(DX_Node *t = vis->first; t != 0; t = t->next)
    {
      if(!dx_tag_is(t, "Type")) { continue; }
      String8 name = dx_attr(t, "Name");
      if(name.size == 0)
      {
        DX_Diag *d = push_array(da, DX_Diag, 1);
        d->line = t->line;
        d->col = t->col;
        d->severity = str8_lit("warning");
        d->message = str8_lit("<Type> element is missing required Name attribute");
        if(diags->last != 0) { diags->last->next = d; } else { diags->first = d; }
        diags->last = d;
        diags->count += 1;
        continue;
      }
      nv_register_with_source(name, t, src->id_num, prio_override, has_prio_override);
      added_types += 1;
      for(DX_Node *alt = t->first; alt != 0; alt = alt->next)
      {
        if(dx_tag_is(alt, "AlternativeType"))
        {
          String8 alt_name = dx_attr(alt, "Name");
          if(alt_name.size != 0)
          {
            nv_register_with_source(alt_name, t, src->id_num, prio_override, has_prio_override);
            added_types += 1;
          }
        }
      }
    }
  }
  if(!saw_auto_vis && diags->count == 0)
  {
    DX_Diag *d = push_array(da, DX_Diag, 1);
    d->line = 1;
    d->col = 1;
    d->severity = str8_lit("warning");
    d->message = str8_lit("No <AutoVisualizer> root element found");
    if(diags->last != 0) { diags->last->next = d; } else { diags->first = d; }
    diags->last = d;
    diags->count += 1;
  }
  src->type_count = added_types;
  src->diag_count = diags->count;
  if(replacing) { nv_rebuild_index(); }
  else          { nv_cache_invalidate(); }
  nv_file_count += replacing ? 0 : 1;
  if(src_out != 0) { *src_out = src; }
  return added_types > 0;
}

internal B32
nv_load_text_with_id(String8 id, String8 kind, String8 text)
{
  U64 hash = u64_hash_from_str8(text);
  for(U64 idx = 0; idx < nv_text_hash_count; idx += 1)
  {
    if(nv_text_hashes[idx] == hash) { return 0; }
  }
  if(nv_text_hash_count < ArrayCount(nv_text_hashes)) { nv_text_hashes[nv_text_hash_count++] = hash; }
  return nv_load_source(0, id, kind, text, 0, 0, 0, 0);
}

internal B32
nv_load_text(String8 text)
{
  Temp scratch = scratch_begin(0, 0);
  String8 id = push_str8f(scratch.arena, "embedded:%I64u", nv_next_source_id);
  B32 ok = nv_load_text_with_id(id, str8_lit("pdb"), text);
  scratch_end(scratch);
  return ok;
}

internal B32
nv_load_file(String8 path)
{
  Temp scratch = scratch_begin(0, 0);
  String8 data = data_from_file_path(scratch.arena, path);
  B32 ok = data.size != 0 && nv_load_source(0, path, str8_lit("file"), data, 0, 0, 0, 0);
  scratch_end(scratch);
  return ok;
}

////////////////////////////////
//~ Type Matching

// `*` matches any text without crossing the end of the enclosing template argument list
internal B32
nv_glob(String8 pat, U64 pi, String8 str, U64 si, String8 *caps, U64 cap_idx, U64 *cap_count)
{
  if(pi == pat.size)
  {
    if(si == str.size) { *cap_count = cap_idx; return 1; }
    return 0;
  }
  if(pat.str[pi] == '*')
  {
    S64 depth = 0;
    for(U64 len = 0; si + len <= str.size; len += 1)
    {
      if(depth == 0)
      {
        if(cap_idx < NV_MAX_CAPS) { caps[cap_idx] = str8(str.str + si, len); }
        if(nv_glob(pat, pi + 1, str, si + len, caps, cap_idx + 1, cap_count)) { return 1; }
      }
      if(si + len == str.size) { break; }
      U8 c = str.str[si + len];
      if(c == '<' || c == '(') { depth += 1; }
      else if(c == '>' || c == ')')
      {
        if(depth == 0) { break; }
        depth -= 1;
      }
    }
    return 0;
  }
  if(si < str.size && pat.str[pi] == str.str[si])
  {
    return nv_glob(pat, pi + 1, str, si + 1, caps, cap_idx, cap_count);
  }
  return 0;
}

internal void
nv_match_consider_list(NvType *head, String8 norm_name, U64 prefix_hash, String8 prefix, B32 check_prefix, NvType **best_io, NvMatch *best_match_io)
{
  for(NvType *t = head; t != 0; t = t->bucket_next)
  {
    if(t->disabled) { continue; }
    if(check_prefix && (t->prefix_hash != prefix_hash || !str8_match(t->base_prefix, prefix, 0))) { continue; }
    NvMatch m = {0};
    if(nv_glob(t->pattern, 0, norm_name, 0, m.caps, 0, &m.cap_count))
    {
      m.type = t;
      NvType *best = *best_io;
      if(best == 0 || t->priority > best->priority || (t->priority == best->priority && t->pattern.size > best->pattern.size))
      {
        *best_io = t;
        *best_match_io = m;
      }
    }
  }
}

internal B32
nv_match_name(String8 norm_name, NvMatch *out)
{
  NvType *best = 0;
  NvMatch best_match = {0};
  String8 prefix = nv_base_prefix(norm_name);
  if(prefix.size != 0)
  {
    U64 h = u64_hash_from_str8(prefix);
    nv_match_consider_list(nv_buckets[h & (NV_BUCKET_COUNT - 1)], norm_name, h, prefix, 1, &best, &best_match);
  }
  if(nv_wildcard_first != 0)
  {
    nv_match_consider_list(nv_wildcard_first, norm_name, 0, str8_zero(), 0, &best, &best_match);
  }
  if(best != 0)
  {
    // a `*` that swallowed several template arguments provides one $T<n> per argument
    NvMatch split = best_match;
    split.cap_count = 0;
    for(U64 k = 0; k < best_match.cap_count && k < NV_MAX_CAPS; k += 1)
    {
      String8 cap = best_match.caps[k];
      S64 depth = 0;
      U64 start = 0;
      for(U64 i = 0; i <= cap.size; i += 1)
      {
        U8 c = i < cap.size ? cap.str[i] : ',';
        if(c == '<' || c == '(') { depth += 1; }
        else if(c == '>' || c == ')') { depth -= 1; }
        else if(c == ',' && depth == 0)
        {
          if(split.cap_count < NV_MAX_CAPS) { split.caps[split.cap_count++] = str8_substr(cap, r1u64(start, i)); }
          start = i + 1;
        }
      }
    }
    *out = split;
  }
  return best != 0;
}

internal B32
nv_find_type_uncached(Arena *arena, E_TypeKey base, NvMatch *out, int depth)
{
  if(depth > 6) { return 0; }
  E_TypeKind kind = e_type_kind_from_key(base);
  if(kind != E_TypeKind_Struct && kind != E_TypeKind_Class && kind != E_TypeKind_Union) { return 0; }
  String8 raw = e_type_string_from_key(arena, base);
  U64 *raw_off = push_array(arena, U64, raw.size + 1);
  String8 name = nv_norm_mapped(arena, raw, raw_off);
  if(nv_match_name(name, out))
  {
    for(U64 k = 0; k < out->cap_count && k < NV_MAX_CAPS; k += 1)
    {
      String8 cap = out->caps[k];
      U64 start = (U64)(cap.str - name.str);
      U64 raw_start = raw_off[start];
      U64 raw_end = cap.size != 0 ? raw_off[start + cap.size - 1] + 1 : raw_start;
      out->caps[k] = str8_substr(raw, r1u64(raw_start, raw_end));
    }
    return 1;
  }
  E_Type *type = e_type_from_key(base);
  if(type->members != 0)
  {
    for(U64 idx = 0; idx < type->count; idx += 1)
    {
      if(type->members[idx].kind == E_MemberKind_Base)
      {
        E_TypeKey bkey = e_type_key_unwrap(type->members[idx].type_key, E_TypeUnwrapFlag_Modifiers|E_TypeUnwrapFlag_Aliases);
        if(nv_find_type_uncached(arena, bkey, out, depth + 1)) { return 1; }
      }
    }
  }
  return 0;
}

internal B32
nv_find_type(Arena *arena, E_TypeKey key, NvMatch *out, int depth)
{
  if(nv_first == 0 || depth > 6) { return 0; }
  E_TypeKey base = e_type_key_unwrap(key, E_TypeUnwrapFlag_Modifiers|E_TypeUnwrapFlag_Aliases);
  E_TypeKind kind = e_type_kind_from_key(base);
  if(kind != E_TypeKind_Struct && kind != E_TypeKind_Class && kind != E_TypeKind_Union) { return 0; }

  U64 kh = u64_hash_from_str8(str8_struct(&base));
  NvCacheEntry *ce = &nv_cache[kh & (NV_CACHE_COUNT - 1)];
  if(ce->gen == nv_gen && e_type_key_match(ce->key, base))
  {
    nv_cache_hits += 1;
    if(ce->matched) { *out = ce->match; }
    return ce->matched;
  }

  nv_cache_misses += 1;
  NvMatch m = {0};
  B32 found = nv_find_type_uncached(arena, base, &m, depth);
  if(nv_cache_arena == 0) { nv_cache_arena = arena_alloc(); }
  ce->gen = nv_gen;
  ce->key = base;
  ce->matched = found;
  if(found)
  {
    ce->match = m;
    for(U64 k = 0; k < m.cap_count && k < NV_MAX_CAPS; k += 1)
    {
      ce->match.caps[k] = push_str8_copy(nv_cache_arena, m.caps[k]);
    }
    *out = ce->match;
  }
  return found;
}

////////////////////////////////
//~ Expression Translation

typedef struct NvVar NvVar;
struct NvVar
{
  String8 name;
  String8 text;
  String8 type;
  U64 val;
  B32 is_ptr;
};

typedef struct NvCtx NvCtx;
struct NvCtx
{
  NvMatch match;
  NvVar vars[NV_MAX_VARS];
  U64 var_count;
  S64 index;
  B32 has_index;
};

internal DX_Node *
nv_intrinsic(NvCtx *c, String8 name)
{
  if(c->match.type == 0) { return 0; }
  for(DX_Node *n = c->match.type->node->first; n != 0; n = n->next)
  {
    if(dx_tag_is(n, "Intrinsic") && str8_match(dx_attr(n, "Name"), name, 0)) { return n; }
  }
  return 0;
}

internal String8 nv_subst(Arena *arena, NvCtx *c, String8 expr);
internal NvVar *nv_var_find(NvCtx *c, String8 name);

// RAD resolves template type names exactly as the compiler wrote them, so `>>` closers need a space
internal String8
nv_fix_closers(Arena *arena, String8 str)
{
  if(dx_find(str, 0, ">>") >= str.size) { return str; }
  String8List out = {0};
  S64 depth = 0;
  for(U64 i = 0; i < str.size; i += 1)
  {
    U8 c = str.str[i];
    if(c == '<' && i > 0 && (nv_is_ident(str.str[i-1]) || str.str[i-1] == ':')) { depth += 1; }
    else if(c == '>' && depth > 0)
    {
      depth -= 1;
      if(i > 0 && str.str[i-1] == '>') { str8_list_push(arena, &out, str8_lit(" ")); }
    }
    str8_list_push(arena, &out, str8(str.str + i, 1));
  }
  return str8_list_join(arena, &out, 0);
}

internal String8
nv_static_constant(String8 id)
{
  // class-scope constants that have no storage in the debug info
  if(str8_match(id, str8_lit("kSSOMask"), 0)) { return str8_lit("0x80"); }
  if(str8_match(id, str8_lit("kHeapMask"), 0)) { return str8_lit("0x8000000000000000"); }
  if(str8_match(id, str8_lit("SSO_CAPACITY"), 0)) { return str8_lit("(23/sizeof($T1))"); }
  return str8_zero();
}

// Translates a natvis expression into one the RAD evaluator accepts when evaluated
// relative to the object (identifiers resolve as members of the parent expression).
internal String8
nv_subst(Arena *arena, NvCtx *c, String8 expr)
{
  String8List out = {0};
  U64 i = 0;
  while(i < expr.size)
  {
    U8 ch = expr.str[i];
    if(ch == '!' && i + 1 < expr.size && expr.str[i+1] == '!')
    {
      str8_list_push(arena, &out, str8_lit("! "));
      i += 1;
      continue;
    }
    if(ch == '"' || ch == '\'')
    {
      U64 j = i + 1;
      while(j < expr.size && expr.str[j] != ch)
      {
        if(expr.str[j] == '\\') { j += 1; }
        j += 1;
      }
      j = Min(j + 1, expr.size);
      str8_list_push(arena, &out, str8_substr(expr, r1u64(i, j)));
      i = j;
      continue;
    }
    if(nv_is_ident_start(ch))
    {
      U64 j = i + 1;
      while(j < expr.size && nv_is_ident(expr.str[j])) { j += 1; }
      String8 id = str8_substr(expr, r1u64(i, j));
      if(j + 2 < expr.size && expr.str[j] == ':' && expr.str[j+1] == ':' && nv_is_ident_start(expr.str[j+2]))
      {
        U64 k = j + 3;
        while(k < expr.size && nv_is_ident(expr.str[k])) { k += 1; }
        if(nv_static_constant(str8_substr(expr, r1u64(j + 2, k))).size != 0)
        {
          i = j + 2;
          continue;
        }
      }
      U64 back = i;
      while(back > 0 && dx_is_space(expr.str[back-1])) { back -= 1; }
      B32 is_member = 0;
      B32 is_scope = 0;
      if(back > 0)
      {
        U8 p = expr.str[back-1];
        if(p == '.') { is_member = 1; }
        else if(p == '>' && back > 1 && expr.str[back-2] == '-') { is_member = 1; }
        else if(p == ':' && back > 1 && expr.str[back-2] == ':') { is_member = 1; is_scope = 1; }
      }
      String8 rep = id;
      if(str8_match(id, str8_lit("$i"), 0) && c->has_index) { rep = push_str8f(arena, "%I64d", c->index); }
      else if(id.size >= 3 && id.str[0] == '$' && id.str[1] == 'T' && !is_member)
      {
        U64 n = 0;
        B32 digits = 1;
        for(U64 k = 2; k < id.size; k += 1)
        {
          if(id.str[k] < '0' || id.str[k] > '9') { digits = 0; break; }
          n = n * 10 + (id.str[k] - '0');
        }
        if(digits && n >= 1 && n <= c->match.cap_count && n <= NV_MAX_CAPS) { rep = c->match.caps[n-1]; }
      }
      else if(str8_match(id, str8_lit("this"), 0) && !is_member) { rep = str8_lit("(&$)"); }
      else if(str8_match(id, str8_lit("nullptr"), 0) && !is_member) { rep = str8_lit("0"); }
      else if((!is_member || is_scope) && nv_static_constant(id).size != 0 && !nv_var_find(c, id))
      {
        rep = push_str8f(arena, "(%S)", nv_subst(arena, c, nv_static_constant(id)));
      }
      else if(!is_member)
      {
        B32 replaced = 0;
        for(U64 v = 0; v < c->var_count; v += 1)
        {
          if(str8_match(c->vars[v].name, id, 0)) { rep = c->vars[v].text; replaced = 1; break; }
        }
        U64 after = j;
        while(after < expr.size && dx_is_space(expr.str[after])) { after += 1; }
        if(!replaced && after < expr.size && expr.str[after] == '(')
        {
          DX_Node *intr = nv_intrinsic(c, id);
          if(intr != 0)
          {
            // expand `name(args)` by substituting parameters textually
            U64 close = after;
            S64 depth = 0;
            for(; close < expr.size; close += 1)
            {
              if(expr.str[close] == '(') { depth += 1; }
              else if(expr.str[close] == ')') { depth -= 1; if(depth == 0) { break; } }
            }
            String8 args = str8_substr(expr, r1u64(after + 1, Min(close, expr.size)));
            String8 body = dx_attr(intr, "Expression");
            U64 param_idx = 0;
            U64 arg_start = 0;
            S64 adepth = 0;
            for(U64 k = 0; k <= args.size; k += 1)
            {
              B32 at_end = (k == args.size);
              if(!at_end)
              {
                if(args.str[k] == '(') { adepth += 1; }
                else if(args.str[k] == ')') { adepth -= 1; }
              }
              if(at_end || (args.str[k] == ',' && adepth == 0))
              {
                String8 arg = dx_trim(str8_substr(args, r1u64(arg_start, k)));
                U64 pn = 0;
                for(DX_Node *p = intr->first; p != 0; p = p->next)
                {
                  if(dx_tag_is(p, "Parameter"))
                  {
                    if(pn == param_idx)
                    {
                      String8 pname = dx_attr(p, "Name");
                      String8List parts = {0};
                      U64 bi = 0;
                      while(bi < body.size)
                      {
                        if(nv_is_ident_start(body.str[bi]))
                        {
                          U64 bj = bi + 1;
                          while(bj < body.size && nv_is_ident(body.str[bj])) { bj += 1; }
                          String8 bid = str8_substr(body, r1u64(bi, bj));
                          str8_list_push(arena, &parts, str8_match(bid, pname, 0) ? push_str8f(arena, "(%S)", arg) : bid);
                          bi = bj;
                        }
                        else
                        {
                          str8_list_push(arena, &parts, str8(body.str + bi, 1));
                          bi += 1;
                        }
                      }
                      body = str8_list_join(arena, &parts, 0);
                      break;
                    }
                    pn += 1;
                  }
                }
                param_idx += 1;
                arg_start = k + 1;
              }
            }
            rep = push_str8f(arena, "(%S)", nv_subst(arena, c, body));
            j = Min(close + 1, expr.size);
          }
        }
      }
      str8_list_push(arena, &out, rep);
      i = j;
      continue;
    }
    str8_list_push(arena, &out, str8(expr.str + i, 1));
    i += 1;
  }
  return nv_fix_closers(arena, str8_list_join(arena, &out, 0));
}

// splits a trailing `,format` specifier off a natvis expression
internal String8
nv_split_format(String8 expr, String8 *fmt_out)
{
  *fmt_out = str8_zero();
  S64 depth = 0;
  U64 last_comma = expr.size;
  for(U64 i = 0; i < expr.size; i += 1)
  {
    U8 c = expr.str[i];
    if(c == '"' || c == '\'')
    {
      U64 j = i + 1;
      while(j < expr.size && expr.str[j] != c) { j += (expr.str[j] == '\\') ? 2 : 1; }
      i = j;
    }
    else if(c == '(' || c == '[' || c == '{') { depth += 1; }
    else if(c == ')' || c == ']' || c == '}') { depth -= 1; }
    else if(c == ',' && depth == 0) { last_comma = i; }
  }
  if(last_comma < expr.size)
  {
    String8 spec = dx_trim(str8_skip(expr, last_comma + 1));
    B32 ok = spec.size != 0;
    if(ok && spec.str[0] != '[')
    {
      for(U64 i = 0; i < spec.size; i += 1)
      {
        if(!nv_is_ident(spec.str[i]) && spec.str[i] != '(' && spec.str[i] != ')') { ok = 0; break; }
      }
    }
    if(ok)
    {
      *fmt_out = spec;
      return str8_prefix(expr, last_comma);
    }
  }
  return expr;
}

////////////////////////////////
//~ Evaluation Helpers

internal E_Eval
nv_eval(Arena *arena, NvCtx *c, E_Eval obj, String8 natvis_expr)
{
  String8 fmt = {0};
  String8 expr = nv_subst(arena, c, nv_split_format(natvis_expr, &fmt));
  return e_eval_wrap(obj, expr);
}

internal String8
nv_error_text(Arena *arena, E_Eval eval)
{
  E_MsgList *msgs = eval.msgs.max_kind != E_MsgKind_Null ? &eval.msgs : &eval.irtree.msgs;
  return msgs->first != 0 ? msgs->first->text : str8_lit("evaluation failed");
}

internal B32
nv_truthy(Arena *arena, NvCtx *c, E_Eval obj, String8 expr)
{
  E_Eval v = nv_eval(arena, c, obj, expr);
  if(dapd_eval_has_error(v)) { return 0; }
  S64 iv = 0;
  F64 fv = 0;
  B32 is_float = 0;
  dapd_numeric_from_eval(v, &iv, &fv, &is_float);
  return is_float ? (fv != 0) : (iv != 0);
}

internal B32
nv_cond_ok(Arena *arena, NvCtx *c, E_Eval obj, DX_Node *node)
{
  String8 cond = dx_attr(node, "Condition");
  if(cond.size == 0) { return 1; }
  return nv_truthy(arena, c, obj, cond);
}

internal B32
nv_int_from_expr(Arena *arena, NvCtx *c, E_Eval obj, String8 expr, S64 *out)
{
  E_Eval v = nv_eval(arena, c, obj, expr);
  if(dapd_eval_has_error(v)) { return 0; }
  S64 iv = 0;
  F64 fv = 0;
  B32 is_float = 0;
  dapd_numeric_from_eval(v, &iv, &fv, &is_float);
  *out = is_float ? (S64)fv : iv;
  return 1;
}

internal B32
nv_read_mem(Arena *arena, U64 addr, U64 size, U8 *out)
{
  if(dapd_inspect == 0 || dapd_inspect->process == &d_entity_nil) { return 0; }
  D_ProcessMemorySlice slice = d_process_memory_slice_from_vaddr_range(arena, dapd_inspect->process->handle, r1u64(addr, addr + size), 1, now_time_us()+2000000);
  if(slice.data.size != size) { return 0; }
  MemoryCopy(out, slice.data.str, size);
  return 1;
}

internal B32
nv_type_is_record(E_TypeKey key)
{
  E_TypeKind kind = e_type_kind_from_key(e_type_key_unwrap(key, E_TypeUnwrapFlag_Modifiers|E_TypeUnwrapFlag_Aliases));
  return kind == E_TypeKind_Struct || kind == E_TypeKind_Class || kind == E_TypeKind_Union;
}

// Reads a string from a char array or char pointer. `count` < 0 means "until NUL".
internal B32
nv_read_string(Arena *arena, E_Eval v, S64 count, U64 forced_elem_size, String8 *out, B32 *wide_out)
{
  E_TypeKey key = e_type_key_unwrap(v.irtree.type_key, DAPD_UNWRAP_FLAGS);
  E_TypeKind kind = e_type_kind_from_key(key);
  U64 addr = 0;
  U64 max_chars = 256;
  E_TypeKey elem = e_type_key_zero();
  if(kind == E_TypeKind_Array)
  {
    if(v.irtree.mode != E_Mode_Offset) { return 0; }
    elem = e_type_key_direct(key);
    addr = e_range_from_eval(v).min;
    max_chars = Min(max_chars, e_type_from_key(key)->count);
  }
  else if(kind == E_TypeKind_Ptr)
  {
    elem = e_type_key_direct(key);
    addr = e_value_eval_from_eval(v).value.u64;
  }
  else
  {
    return 0;
  }
  U64 elem_size = forced_elem_size;
  if(elem_size == 0)
  {
    E_TypeKind elem_kind = e_type_kind_from_key(e_type_key_unwrap(elem, DAPD_UNWRAP_FLAGS));
    B32 is_char = (elem_kind == E_TypeKind_Char8 || elem_kind == E_TypeKind_UChar8 || elem_kind == E_TypeKind_Char16 ||
                   elem_kind == E_TypeKind_UChar16 || elem_kind == E_TypeKind_Char32 || elem_kind == E_TypeKind_UChar32);
    if(!is_char) { return 0; }
    elem_size = e_type_byte_size_from_key(e_type_key_unwrap(elem, DAPD_UNWRAP_FLAGS));
  }
  if(elem_size != 1 && elem_size != 2 && elem_size != 4) { return 0; }
  if(addr == 0) { *out = str8_lit("0x0"); *wide_out = 0; return 1; }
  if(count >= 0) { max_chars = Min(max_chars, (U64)count); }
  U8 *buf = push_array(arena, U8, max_chars * elem_size + 4);
  U64 got = 0;
  while(got < max_chars)
  {
    U64 chunk = Min(16, max_chars - got);
    if(!nv_read_mem(arena, addr + got * elem_size, chunk * elem_size, buf + got * elem_size))
    {
      chunk = 1;
      if(!nv_read_mem(arena, addr + got * elem_size, elem_size, buf + got * elem_size)) { break; }
    }
    B32 hit_nul = 0;
    for(U64 k = 0; k < chunk; k += 1)
    {
      B32 zero = 1;
      for(U64 b = 0; b < elem_size; b += 1) { if(buf[(got + k) * elem_size + b] != 0) { zero = 0; } }
      if(zero && count < 0) { chunk = k; hit_nul = 1; break; }
    }
    got += chunk;
    if(hit_nul) { break; }
  }
  *wide_out = elem_size != 1;
  if(elem_size == 1) { *out = str8(buf, got); }
  else if(elem_size == 2) { *out = str8_from_16(arena, str16((U16 *)buf, got)); }
  else { *out = str8_from_32(arena, str32((U32 *)buf, got)); }
  return 1;
}

internal String8
nv_quote(Arena *arena, String8 str)
{
  String8List out = {0};
  str8_list_push(arena, &out, str8_lit("\""));
  for(U64 i = 0; i < str.size; i += 1)
  {
    U8 c = str.str[i];
    if(c == '"') { str8_list_push(arena, &out, str8_lit("\\\"")); }
    else if(c == '\\') { str8_list_push(arena, &out, str8_lit("\\\\")); }
    else if(c == '\n') { str8_list_push(arena, &out, str8_lit("\\n")); }
    else if(c == '\r') { str8_list_push(arena, &out, str8_lit("\\r")); }
    else if(c == '\t') { str8_list_push(arena, &out, str8_lit("\\t")); }
    else if(c < 0x20) { str8_list_push(arena, &out, push_str8f(arena, "\\x%02x", c)); }
    else { str8_list_push(arena, &out, str8(str.str + i, 1)); }
  }
  str8_list_push(arena, &out, str8_lit("\""));
  return str8_list_join(arena, &out, 0);
}

////////////////////////////////
//~ Display Strings

internal String8 nv_display_view(Arena *arena, E_Eval obj, NvMatch *m, String8 view, int depth, B32 *ok);
internal String8 nv_display(Arena *arena, E_Eval obj, NvMatch *m, int depth, B32 *ok);

internal B32
nv_is_optional(DX_Node *node)
{
  return str8_match(dx_attr(node, "Optional"), str8_lit("true"), StringMatchFlag_CaseInsensitive);
}

internal B32
nv_view_list_contains(String8 list, String8 view)
{
  U64 start = 0;
  for(U64 i = 0; i <= list.size; i += 1)
  {
    if(i == list.size || list.str[i] == ';')
    {
      String8 tok = dx_trim(str8_substr(list, r1u64(start, i)));
      if(tok.size != 0 && str8_match(tok, view, StringMatchFlag_CaseInsensitive)) { return 1; }
      start = i + 1;
    }
  }
  return 0;
}

internal B32
nv_view_ok(DX_Node *node, String8 view)
{
  String8 inc = dx_trim(dx_attr(node, "IncludeView"));
  if(inc.size != 0 && (view.size == 0 || !nv_view_list_contains(inc, view))) { return 0; }
  String8 exc = dx_trim(dx_attr(node, "ExcludeView"));
  if(exc.size != 0 && view.size != 0 && nv_view_list_contains(exc, view)) { return 0; }
  return 1;
}

internal String8
nv_extract_view(String8 fmt)
{
  if(fmt.size > 6 && dx_starts_with(fmt, "view(") && fmt.str[fmt.size - 1] == ')')
  {
    return dx_trim(str8_substr(fmt, r1u64(5, fmt.size - 1)));
  }
  return str8_zero();
}

internal B32
nv_has_ui_visualizer(NvMatch *m, String8 service_id)
{
  if(m == 0 || m->type == 0) { return 0; }
  for(DX_Node *n = m->type->node->first; n != 0; n = n->next)
  {
    if(!dx_tag_is(n, "UIVisualizer")) { continue; }
    if(service_id.size == 0 || str8_match(dx_attr(n, "ServiceId"), service_id, StringMatchFlag_CaseInsensitive))
    {
      return 1;
    }
  }
  return 0;
}

// text of one value, honoring a natvis format specifier
internal char *
nv_hresult_name(U32 hr)
{
  switch(hr)
  {
    case 0x00000000u: return "S_OK";
    case 0x00000001u: return "S_FALSE";
    case 0x80004001u: return "E_NOTIMPL";
    case 0x80004002u: return "E_NOINTERFACE";
    case 0x80004003u: return "E_POINTER";
    case 0x80004004u: return "E_ABORT";
    case 0x80004005u: return "E_FAIL";
    case 0x8000FFFFu: return "E_UNEXPECTED";
    case 0x80070005u: return "E_ACCESSDENIED";
    case 0x80070006u: return "E_HANDLE";
    case 0x8007000Eu: return "E_OUTOFMEMORY";
    case 0x80070057u: return "E_INVALIDARG";
    default: return 0;
  }
}

internal String8
nv_strip_leading_addr(String8 s)
{
  if(s.size < 3 || s.str[0] != '0' || (s.str[1] != 'x' && s.str[1] != 'X')) { return s; }
  U64 i = 2;
  while(i < s.size && char_is_digit(s.str[i], 16)) { i += 1; }
  if(i < s.size && s.str[i] == ' ') { i += 1; }
  if(i < s.size && (s.str[i] == '[' || s.str[i] == '{' || s.str[i] == '"' || s.str[i] == '\''))
  {
    return str8_skip(s, i);
  }
  return s;
}

internal String8
nv_value_text(Arena *arena, NvCtx *c, E_Eval v, String8 fmt, int depth)
{
  if(dapd_eval_has_error(v))
  {
    return push_str8f(arena, "<error: %S>", nv_error_text(arena, v));
  }
  B32 no_natvis = str8_match(fmt, str8_lit("nv"), 0) || str8_match(fmt, str8_lit("!"), 0);
  B32 no_addr = str8_match(fmt, str8_lit("na"), 0);
  B32 is_string_fmt = fmt.size != 0 && (fmt.str[0] == 's' || fmt.str[0] == '[');
  if(is_string_fmt)
  {
    S64 count = -1;
    U64 forced_size = 0;
    if(fmt.str[0] == '[')
    {
      String8 inner = str8_substr(fmt, r1u64(1, fmt.size > 1 && fmt.str[fmt.size-1] == ']' ? fmt.size - 1 : fmt.size));
      count = s64_from_str8(dx_trim(inner), 10);
      if(count <= 0) { count = -1; }
    }
    else if(str8_match(fmt, str8_lit("su"), 0) || str8_match(fmt, str8_lit("sub"), 0)) { forced_size = 2; }
    else if(str8_match(fmt, str8_lit("s32"), 0) || str8_match(fmt, str8_lit("s32b"), 0)) { forced_size = 4; }
    else if(str8_match(fmt, str8_lit("s8"), 0) || str8_match(fmt, str8_lit("s8b"), 0) ||
            str8_match(fmt, str8_lit("s"), 0) || str8_match(fmt, str8_lit("sb"), 0)) { forced_size = 1; }
    String8 text = {0};
    B32 wide = 0;
    if(nv_read_string(arena, v, count, forced_size, &text, &wide))
    {
      B32 bare = fmt.str[fmt.size-1] == 'b' || fmt.str[0] == '[';
      return bare ? text : nv_quote(arena, text);
    }
  }
  if(!no_natvis && nv_type_is_record(v.irtree.type_key) && depth < NV_MAX_DEPTH)
  {
    NvMatch m = {0};
    if(nv_find_type(arena, v.irtree.type_key, &m, 0))
    {
      B32 ok = 0;
      String8 view = nv_extract_view(fmt);
      String8 shown = nv_display_view(arena, v, &m, view, depth + 1, &ok);
      if(ok) { return no_addr ? nv_strip_leading_addr(shown) : shown; }
    }
  }
  E_TypeKey key = e_type_key_unwrap(v.irtree.type_key, DAPD_UNWRAP_FLAGS);
  E_TypeKind kind = e_type_kind_from_key(key);
  B32 is_int = e_type_kind_is_integer(kind) || kind == E_TypeKind_Bool || kind == E_TypeKind_Enum || e_type_kind_is_pointer_or_ref(kind);
  if(is_int && fmt.size != 0)
  {
    E_Eval ev = e_value_eval_from_eval(v);
    U64 sz = e_type_byte_size_from_key(key);
    U64 uval = ev.value.u64;
    if(sz == 1)      { uval = ev.value.u8; }
    else if(sz == 2) { uval = ev.value.u16; }
    else if(sz == 4) { uval = ev.value.u32; }
    S64 sval = (S64)uval;
    if(sz == 1)      { sval = (S64)(S8)uval; }
    else if(sz == 2) { sval = (S64)(S16)uval; }
    else if(sz == 4) { sval = (S64)(S32)uval; }
    if(str8_match(fmt, str8_lit("x"), 0) || str8_match(fmt, str8_lit("h"), 0)) { return push_str8f(arena, "0x%I64x", uval); }
    if(str8_match(fmt, str8_lit("X"), 0)) { return push_str8f(arena, "0x%I64X", uval); }
    if(str8_match(fmt, str8_lit("d"), 0) || str8_match(fmt, str8_lit("i"), 0)) { return push_str8f(arena, "%I64d", sval); }
    if(str8_match(fmt, str8_lit("u"), 0)) { return push_str8f(arena, "%I64u", uval); }
    if(str8_match(fmt, str8_lit("o"), 0)) { return push_str8f(arena, "0%I64o", uval); }
    if(str8_match(fmt, str8_lit("b"), 0))
    {
      U8 bits[68] = {'0', 'b'};
      U64 nbits = (sz == 1) ? 8 : (sz == 2) ? 16 : (sz == 4) ? 32 : 64;
      for(U64 bi = 0; bi < nbits; bi += 1)
      {
        bits[2 + bi] = ((uval >> (nbits - 1 - bi)) & 1) ? '1' : '0';
      }
      return push_str8_copy(arena, str8(bits, 2 + nbits));
    }
    if(str8_match(fmt, str8_lit("c"), 0))
    {
      U8 ch = (U8)(uval & 0xff);
      if(ch == '\n')      { return push_str8f(arena, "%u '\\n'", (U32)ch); }
      else if(ch == '\r') { return push_str8f(arena, "%u '\\r'", (U32)ch); }
      else if(ch == '\t') { return push_str8f(arena, "%u '\\t'", (U32)ch); }
      else if(ch == '\0') { return push_str8f(arena, "0 '\\0'"); }
      else if(ch >= 0x20 && ch < 0x7f) { return push_str8f(arena, "%u '%c'", (U32)ch, (char)ch); }
      return push_str8f(arena, "%u '\\x%02x'", (U32)ch, (U32)ch);
    }
    if(str8_match(fmt, str8_lit("hr"), 0))
    {
      U32 hr = (U32)uval;
      char *hr_name = nv_hresult_name(hr);
      return hr_name ? push_str8f(arena, "0x%08x (%s)", hr, hr_name) : push_str8f(arena, "0x%08x", hr);
    }
  }
  U32 saved = ses.value_radix;
  if(str8_match(fmt, str8_lit("x"), 0) || str8_match(fmt, str8_lit("X"), 0) || str8_match(fmt, str8_lit("h"), 0)) { ses.value_radix = 16; }
  else if(str8_match(fmt, str8_lit("d"), 0)) { ses.value_radix = 10; }
  String8 result = dapd_value_string_ex(arena, v, no_addr);
  ses.value_radix = saved;
  return no_addr ? nv_strip_leading_addr(result) : result;
}

internal String8
nv_interpolate_checked(Arena *arena, NvCtx *c, E_Eval obj, String8 text, int depth, B32 *had_err_out)
{
  String8List out = {0};
  U64 i = 0;
  while(i < text.size)
  {
    U8 ch = text.str[i];
    if(ch == '{' && i + 1 < text.size && text.str[i+1] == '{')
    {
      str8_list_push(arena, &out, str8_lit("{"));
      i += 2;
    }
    else if(ch == '}' && i + 1 < text.size && text.str[i+1] == '}')
    {
      str8_list_push(arena, &out, str8_lit("}"));
      i += 2;
    }
    else if(ch == '{')
    {
      S64 depth_braces = 1;
      U64 j = i + 1;
      while(j < text.size && depth_braces > 0)
      {
        if(text.str[j] == '{') { depth_braces += 1; }
        else if(text.str[j] == '}') { depth_braces -= 1; }
        j += 1;
      }
      String8 inner = str8_substr(text, r1u64(i + 1, depth_braces == 0 ? j - 1 : j));
      String8 fmt = {0};
      String8 expr = nv_split_format(inner, &fmt);
      E_Eval v = e_eval_wrap(obj, nv_subst(arena, c, expr));
      if(dapd_eval_has_error(v) && had_err_out != 0) { *had_err_out = 1; }
      str8_list_push(arena, &out, nv_value_text(arena, c, v, fmt, depth));
      i = j;
    }
    else if(dx_is_space(ch))
    {
      if(out.total_size != 0 && out.last->string.size != 0 && out.last->string.str[out.last->string.size-1] != ' ') { str8_list_push(arena, &out, str8_lit(" ")); }
      i += 1;
    }
    else
    {
      str8_list_push(arena, &out, str8(text.str + i, 1));
      i += 1;
    }
  }
  return dx_trim(str8_list_join(arena, &out, 0));
}

internal String8
nv_interpolate(Arena *arena, NvCtx *c, E_Eval obj, String8 text, int depth)
{
  return nv_interpolate_checked(arena, c, obj, text, depth, 0);
}

internal void
nv_ctx_init(NvCtx *c, NvMatch *m)
{
  MemoryZeroStruct(c);
  c->match = *m;
}

internal String8
nv_string_view(Arena *arena, E_Eval obj, NvMatch *m, String8 view, B32 *ok)
{
  *ok = 0;
  NvCtx c = {0};
  nv_ctx_init(&c, m);
  for(DX_Node *n = m->type->node->first; n != 0; n = n->next)
  {
    if(!dx_tag_is(n, "StringView")) { continue; }
    if(!nv_view_ok(n, view) || !nv_cond_ok(arena, &c, obj, n)) { continue; }
    String8 fmt = {0};
    String8 expr = nv_split_format(dx_trim(n->text), &fmt);
    E_Eval v = e_eval_wrap(obj, nv_subst(arena, &c, expr));
    if(dapd_eval_has_error(v))
    {
      if(nv_is_optional(n)) { continue; }
      return str8_zero();
    }
    if(fmt.size == 0) { fmt = str8_lit("sb"); }
    *ok = 1;
    return nv_value_text(arena, &c, v, fmt, 1);
  }
  return str8_zero();
}

internal String8
nv_display_view(Arena *arena, E_Eval obj, NvMatch *m, String8 view, int depth, B32 *ok)
{
  *ok = 0;
  NvCtx c = {0};
  nv_ctx_init(&c, m);
  for(DX_Node *n = m->type->node->first; n != 0; n = n->next)
  {
    if(!dx_tag_is(n, "DisplayString")) { continue; }
    if(!nv_view_ok(n, view) || !nv_cond_ok(arena, &c, obj, n)) { continue; }
    B32 had_err = 0;
    String8 res = nv_interpolate_checked(arena, &c, obj, n->text, depth, &had_err);
    if(had_err && nv_is_optional(n)) { continue; }
    *ok = 1;
    return res;
  }
  // Fallback to <StringView> or <SmartPointer> when no <DisplayString> matched.
  String8 sv = nv_string_view(arena, obj, m, view, ok);
  if(*ok) { return nv_quote(arena, sv); }
  for(DX_Node *n = m->type->node->first; n != 0; n = n->next)
  {
    if(!dx_tag_is(n, "SmartPointer")) { continue; }
    if(!nv_view_ok(n, view) || !nv_cond_ok(arena, &c, obj, n)) { continue; }
    E_Eval pv = nv_eval(arena, &c, obj, dx_trim(n->text));
    if(dapd_eval_has_error(pv)) { if(nv_is_optional(n)) { continue; } break; }
    U64 addr = e_value_eval_from_eval(pv).value.u64;
    *ok = 1;
    if(addr == 0) { return str8_lit("empty"); }
    E_Eval dv = e_eval_wrap(obj, push_str8f(arena, "*(%S)", nv_subst(arena, &c, dx_trim(n->text))));
    if(!dapd_eval_has_error(dv)) { return nv_value_text(arena, &c, dv, str8_zero(), depth + 1); }
    return push_str8f(arena, "0x%I64x", addr);
  }
  return str8_zero();
}

internal String8
nv_display(Arena *arena, E_Eval obj, NvMatch *m, int depth, B32 *ok)
{
  return nv_display_view(arena, obj, m, str8_zero(), depth, ok);
}

////////////////////////////////
//~ Expansion

typedef struct NvItem NvItem;
struct NvItem
{
  NvItem *next;
  String8 name;
  String8 ctx;     // optional expression (relative to the object) for the context the item expression is evaluated in
  String8 expr;    // relative to the object, or to ctx
  String8 fmt;
  String8 value;   // synthetic items carry a fixed value
  B32 synthetic;
  B32 expanded;
};

typedef struct NvItemList NvItemList;
struct NvItemList
{
  NvItem *first;
  NvItem *last;
  U64 count;
  U64 cap;
  U64 skip;
  B32 more;
};

internal NvItem *
nv_item_push(Arena *arena, NvItemList *list)
{
  if(list->skip > 0) { list->skip -= 1; return 0; }
  if(list->count >= list->cap) { list->more = 1; return 0; }
  NvItem *it = push_array(arena, NvItem, 1);
  if(list->last != 0) { list->last->next = it; } else { list->first = it; }
  list->last = it;
  list->count += 1;
  return it;
}

internal void
nv_item_error(Arena *arena, NvItemList *list, String8 what, E_Eval v)
{
  NvItem *it = nv_item_push(arena, list);
  if(it != 0)
  {
    it->name = str8_lit("[natvis error]");
    it->synthetic = 1;
    it->value = push_str8f(arena, "%S: %S", what, nv_error_text(arena, v));
  }
}

internal B32
nv_in_range(U64 addr, Rng1U64 range)
{
  return range.min != 0 && range.min <= addr && addr < range.max;
}

internal String8
nv_node_ctx_expr(Arena *arena, E_Eval ptr, U64 addr)
{
  return push_str8f(arena, "*((%S)0x%I64x)", e_type_string_from_key(arena, ptr.irtree.type_key), addr);
}

typedef struct NvAddrSet NvAddrSet;
struct NvAddrSet
{
  U64 *slots;
  U64 cap;
  U64 count;
};

internal void
nv_addr_set_init(Arena *arena, NvAddrSet *set, U64 cap)
{
  set->cap = cap;
  set->count = 0;
  set->slots = push_array(arena, U64, cap);
}

// Returns 1 if inserted (new), 0 if already seen (cycle) or full.
internal B32
nv_addr_set_insert(NvAddrSet *set, U64 addr)
{
  if(addr == 0 || set->count * 2 >= set->cap) { return 0; }
  U64 mask = set->cap - 1;
  U64 slot = (addr * 11400714819323198485ull) & mask;
  for(U64 probe = 0; probe < set->cap; probe += 1)
  {
    U64 cur = set->slots[slot];
    if(cur == addr) { return 0; }
    if(cur == 0) { set->slots[slot] = addr; set->count += 1; return 1; }
    slot = (slot + 1) & mask;
  }
  return 0;
}

internal void
nv_expand_linked_list(Arena *arena, NvCtx *c, E_Eval obj, DX_Node *node, NvItemList *out)
{
  DX_Node *head = dx_child(node, "HeadPointer");
  DX_Node *next = dx_child(node, "NextPointer");
  DX_Node *value = dx_child(node, "ValueNode");
  DX_Node *size = dx_child(node, "Size");
  if(head == 0 || next == 0 || value == 0) { return; }
  S64 limit = 1<<30;
  if(size != 0 && !nv_int_from_expr(arena, c, obj, dx_trim(size->text), &limit)) { limit = 1<<30; }
  Rng1U64 obj_range = obj.irtree.mode == E_Mode_Offset ? e_range_from_eval(obj) : r1u64(0, 0);
  E_Eval ptr = nv_eval(arena, c, obj, dx_trim(head->text));
  NvAddrSet seen = {0};
  nv_addr_set_init(arena, &seen, 16384);
  for(S64 k = 0; k < limit; k += 1)
  {
    if(dapd_eval_has_error(ptr)) { if(!nv_is_optional(node)) { nv_item_error(arena, out, str8_lit("HeadPointer/NextPointer"), ptr); } return; }
    U64 addr = e_value_eval_from_eval(ptr).value.u64;
    if(addr == 0 || nv_in_range(addr, obj_range)) { return; }
    if(!nv_addr_set_insert(&seen, addr)) { return; }
    String8 ctx = nv_node_ctx_expr(arena, ptr, addr);
    String8 fmt = {0};
    NvItem *it = nv_item_push(arena, out);
    if(it != 0)
    {
      it->name = push_str8f(arena, "[%I64d]", k);
      it->ctx = ctx;
      it->expr = nv_subst(arena, c, nv_split_format(dx_trim(value->text), &fmt));
      it->fmt = fmt;
    }
    else if(out->more)
    {
      return;
    }
    E_Eval node_obj = e_eval_wrap(obj, ctx);
    ptr = nv_eval(arena, c, node_obj, dx_trim(next->text));
  }
}

internal void
nv_expand_tree(Arena *arena, NvCtx *c, E_Eval obj, DX_Node *node, NvItemList *out)
{
  DX_Node *head = dx_child(node, "HeadPointer");
  DX_Node *left = dx_child(node, "LeftPointer");
  DX_Node *right = dx_child(node, "RightPointer");
  DX_Node *value = dx_child(node, "ValueNode");
  DX_Node *size = dx_child(node, "Size");
  if(head == 0 || left == 0 || right == 0 || value == 0) { return; }
  S64 limit = 1<<30;
  if(size != 0 && !nv_int_from_expr(arena, c, obj, dx_trim(size->text), &limit)) { limit = 1<<30; }
  Rng1U64 obj_range = obj.irtree.mode == E_Mode_Offset ? e_range_from_eval(obj) : r1u64(0, 0);
  typedef struct { E_Eval ptr; U64 addr; } Frame;
  Frame stack[96];
  U64 depth = 0;
  NvAddrSet seen = {0};
  nv_addr_set_init(arena, &seen, 16384);
  E_Eval cur = nv_eval(arena, c, obj, dx_trim(head->text));
  S64 emitted = 0;
  for(U64 guard = 0; guard < NV_MAX_LOOP && emitted < limit; guard += 1)
  {
    while(1)
    {
      if(dapd_eval_has_error(cur)) { if(!nv_is_optional(node)) { nv_item_error(arena, out, str8_lit("tree pointer"), cur); } return; }
      U64 addr = e_value_eval_from_eval(cur).value.u64;
      if(addr == 0 || nv_in_range(addr, obj_range) || depth >= ArrayCount(stack)) { break; }
      if(!nv_addr_set_insert(&seen, addr)) { break; }
      stack[depth].ptr = cur;
      stack[depth].addr = addr;
      depth += 1;
      E_Eval node_obj = e_eval_wrap(obj, nv_node_ctx_expr(arena, cur, addr));
      cur = nv_eval(arena, c, node_obj, dx_trim(left->text));
    }
    if(depth == 0) { return; }
    depth -= 1;
    Frame f = stack[depth];
    String8 ctx = nv_node_ctx_expr(arena, f.ptr, f.addr);
    String8 fmt = {0};
    NvItem *it = nv_item_push(arena, out);
    if(it != 0)
    {
      it->name = push_str8f(arena, "[%I64d]", emitted);
      it->ctx = ctx;
      it->expr = nv_subst(arena, c, nv_split_format(dx_trim(value->text), &fmt));
      it->fmt = fmt;
    }
    else if(out->more)
    {
      return;
    }
    emitted += 1;
    E_Eval node_obj = e_eval_wrap(obj, ctx);
    cur = nv_eval(arena, c, node_obj, dx_trim(right->text));
  }
}

internal void
nv_expand_array(Arena *arena, NvCtx *c, E_Eval obj, DX_Node *node, NvItemList *out)
{
  DX_Node *ptr = 0;
  for(DX_Node *n = node->first; n != 0; n = n->next)
  {
    if(dx_tag_is(n, "ValuePointer") && nv_cond_ok(arena, c, obj, n)) { ptr = n; break; }
  }
  if(ptr == 0) { return; }

  S64 rank = 1;
  DX_Node *rank_node = dx_child(node, "Rank");
  if(rank_node != 0) { nv_int_from_expr(arena, c, obj, dx_trim(rank_node->text), &rank); }
  if(rank < 1) { rank = 1; }
  if(rank > 8) { rank = 8; }

  DX_Node *dir_node = dx_child(node, "Direction");
  B32 backward = dir_node != 0 && str8_match(dx_trim(dir_node->text), str8_lit("Backward"), StringMatchFlag_CaseInsensitive);

  S64 dims[8] = {0};
  S64 total = 1;
  for(S64 d = 0; d < rank; d += 1)
  {
    c->index = d;
    c->has_index = (rank > 1);
    DX_Node *sz_node = 0;
    for(DX_Node *n = node->first; n != 0; n = n->next)
    {
      if(dx_tag_is(n, "Size") && nv_cond_ok(arena, c, obj, n)) { sz_node = n; break; }
    }
    if(sz_node == 0) { c->has_index = 0; return; }
    E_Eval size_eval = nv_eval(arena, c, obj, dx_trim(sz_node->text));
    c->has_index = 0;
    if(dapd_eval_has_error(size_eval))
    {
      if(!nv_is_optional(node)) { nv_item_error(arena, out, str8_lit("Size"), size_eval); }
      return;
    }
    S64 iv = 0; F64 fv = 0; B32 is_float = 0;
    dapd_numeric_from_eval(size_eval, &iv, &fv, &is_float);
    dims[d] = is_float ? (S64)fv : iv;
    if(dims[d] <= 0) { return; }
    total *= dims[d];
  }

  String8 fmt = {0};
  String8 base = nv_subst(arena, c, nv_split_format(dx_trim(ptr->text), &fmt));
  S64 start_k = 0;
  if(total > 0 && out->skip > 0)
  {
    U64 adv = Min(out->skip, (U64)total);
    out->skip -= adv;
    start_k = (S64)adv;
  }
  for(S64 k = start_k; k < total; k += 1)
  {
    NvItem *it = nv_item_push(arena, out);
    if(it == 0) { return; }
    if(rank == 1)
    {
      it->name = push_str8f(arena, "[%I64d]", k);
    }
    else
    {
      S64 coords[8] = {0};
      S64 rem = k;
      if(backward)
      {
        for(S64 d = 0; d < rank; d += 1) { coords[d] = rem % dims[d]; rem /= dims[d]; }
      }
      else
      {
        for(S64 d = rank - 1; d >= 0; d -= 1) { coords[d] = rem % dims[d]; rem /= dims[d]; }
      }
      String8List parts = {0};
      str8_list_push(arena, &parts, str8_lit("["));
      for(S64 d = 0; d < rank; d += 1) { str8_list_pushf(arena, &parts, "%s%I64d", d ? ", " : "", coords[d]); }
      str8_list_push(arena, &parts, str8_lit("]"));
      it->name = str8_list_join(arena, &parts, 0);
    }
    it->expr = push_str8f(arena, "(%S)[%I64d]", base, k);
    it->fmt = fmt;
  }
}

internal void
nv_expand_index_list(Arena *arena, NvCtx *c, E_Eval obj, DX_Node *node, NvItemList *out)
{
  DX_Node *size = dx_child(node, "Size");
  DX_Node *value = dx_child(node, "ValueNode");
  if(size == 0 || value == 0) { return; }
  S64 count = 0;
  if(!nv_int_from_expr(arena, c, obj, dx_trim(size->text), &count)) { return; }
  S64 start_k = 0;
  if(count > 0 && out->skip > 0)
  {
    U64 adv = Min(out->skip, (U64)count);
    out->skip -= adv;
    start_k = (S64)adv;
  }
  for(S64 k = start_k; k < count; k += 1)
  {
    NvItem *it = nv_item_push(arena, out);
    if(it == 0) { return; }
    c->index = k;
    c->has_index = 1;
    it->name = push_str8f(arena, "[%I64d]", k);
    it->expr = nv_subst(arena, c, dx_trim(value->text));
    c->has_index = 0;
  }
}

typedef struct NvRun NvRun;
struct NvRun
{
  Arena *arena;
  NvCtx *c;
  E_Eval obj;
  NvItemList *out;
  U64 steps;
  S64 size_limit;
  B32 done;
};

internal void
nv_var_set(NvRun *r, NvVar *var, E_Eval v)
{
  E_TypeKey key = e_type_key_unwrap(v.irtree.type_key, DAPD_UNWRAP_FLAGS);
  if(e_type_kind_from_key(key) == E_TypeKind_Ptr)
  {
    var->is_ptr = 1;
    var->type = e_type_string_from_key(r->arena, v.irtree.type_key);
    var->val = e_value_eval_from_eval(v).value.u64;
    var->text = push_str8f(r->arena, "((%S)0x%I64x)", var->type, var->val);
  }
  else
  {
    S64 iv = 0; F64 fv = 0; B32 is_float = 0;
    dapd_numeric_from_eval(v, &iv, &fv, &is_float);
    if(is_float) { iv = (S64)fv; }
    var->is_ptr = 0;
    var->val = (U64)iv;
    var->text = iv < 0 ? push_str8f(r->arena, "(%I64d)", iv) : push_str8f(r->arena, "%I64d", iv);
  }
}

internal NvVar *
nv_var_find(NvCtx *c, String8 name)
{
  for(U64 i = 0; i < c->var_count; i += 1)
  {
    if(str8_match(c->vars[i].name, name, 0)) { return &c->vars[i]; }
  }
  return 0;
}

// `x = e`, `x += e`, `x -= e`, `x++`, `x--`
internal void
nv_exec_assign(NvRun *r, String8 stmt)
{
  stmt = dx_trim(stmt);
  U64 i = 0;
  while(i < stmt.size && nv_is_ident(stmt.str[i])) { i += 1; }
  String8 name = str8_prefix(stmt, i);
  NvVar *var = nv_var_find(r->c, name);
  if(var == 0) { return; }
  String8 rest = dx_trim(str8_skip(stmt, i));
  String8 rhs = {0};
  if(dx_starts_with(rest, "++")) { rhs = push_str8f(r->arena, "%S + 1", name); }
  else if(dx_starts_with(rest, "--")) { rhs = push_str8f(r->arena, "%S - 1", name); }
  else if(dx_starts_with(rest, "+=")) { rhs = push_str8f(r->arena, "%S + (%S)", name, str8_skip(rest, 2)); }
  else if(dx_starts_with(rest, "-=")) { rhs = push_str8f(r->arena, "%S - (%S)", name, str8_skip(rest, 2)); }
  else if(dx_starts_with(rest, "=") && !dx_starts_with(rest, "==")) { rhs = str8_skip(rest, 1); }
  else { return; }
  E_Eval v = nv_eval(r->arena, r->c, r->obj, rhs);
  if(dapd_eval_has_error(v)) { nv_item_error(r->arena, r->out, str8_lit("Exec"), v); r->done = 1; return; }
  nv_var_set(r, var, v);
}

internal void
nv_run_stmts(NvRun *r, DX_Node *parent)
{
  B32 prev_taken = 0;
  for(DX_Node *n = parent->first; n != 0 && !r->done; n = n->next)
  {
    if(++r->steps > NV_MAX_LOOP) { r->done = 1; return; }
    if(dx_tag_is(n, "Exec"))
    {
      nv_exec_assign(r, n->text);
    }
    else if(dx_tag_is(n, "Break"))
    {
      if(nv_cond_ok(r->arena, r->c, r->obj, n)) { r->done = 1; return; }
    }
    else if(dx_tag_is(n, "Item"))
    {
      if(!nv_cond_ok(r->arena, r->c, r->obj, n)) { continue; }
      NvItem *it = nv_item_push(r->arena, r->out);
      if(it == 0) { r->done = 1; return; }
      String8 name = dx_attr(n, "Name");
      String8 fmt = {0};
      it->name = name.size != 0 ? nv_interpolate(r->arena, r->c, r->obj, name, 1) : push_str8f(r->arena, "[%I64u]", r->out->count - 1);
      it->expr = nv_subst(r->arena, r->c, nv_split_format(dx_trim(n->text), &fmt));
      it->fmt = fmt;
      if(r->size_limit >= 0 && (S64)r->out->count >= r->size_limit) { r->done = 1; return; }
    }
    else if(dx_tag_is(n, "If") || dx_tag_is(n, "Elseif") || dx_tag_is(n, "Else"))
    {
      B32 is_if = dx_tag_is(n, "If");
      B32 take = 0;
      if(is_if) { take = nv_cond_ok(r->arena, r->c, r->obj, n); prev_taken = take; }
      else if(!prev_taken)
      {
        take = dx_tag_is(n, "Else") ? 1 : nv_cond_ok(r->arena, r->c, r->obj, n);
        if(take) { prev_taken = 1; }
      }
      if(take) { nv_run_stmts(r, n); }
    }
    else if(dx_tag_is(n, "Loop"))
    {
      while(!r->done && r->steps < NV_MAX_LOOP)
      {
        if(!nv_cond_ok(r->arena, r->c, r->obj, n)) { break; }
        U64 before = r->steps;
        nv_run_stmts(r, n);
        if(r->steps == before) { break; }
      }
      // a Break inside the loop only ends the loop
      if(r->steps < NV_MAX_LOOP && r->out->more == 0) { r->done = 0; }
    }
  }
}

internal void
nv_expand_custom(Arena *arena, NvCtx *c, E_Eval obj, DX_Node *node, NvItemList *out)
{
  NvRun r = {arena, c, obj, out, 0, -1, 0};
  DX_Node *size = dx_child(node, "Size");
  if(size != 0) { nv_int_from_expr(arena, c, obj, dx_trim(size->text), &r.size_limit); }
  for(DX_Node *n = node->first; n != 0; n = n->next)
  {
    if(dx_tag_is(n, "Variable") && c->var_count < NV_MAX_VARS)
    {
      NvVar *var = &c->vars[c->var_count];
      MemoryZeroStruct(var);
      var->name = dx_attr(n, "Name");
      var->text = str8_lit("0");
      c->var_count += 1;
      String8 init = dx_attr(n, "InitialValue");
      if(init.size != 0)
      {
        E_Eval v = nv_eval(arena, c, obj, init);
        if(dapd_eval_has_error(v)) { nv_item_error(arena, out, str8_lit("Variable"), v); return; }
        nv_var_set(&r, var, v);
      }
    }
  }
  for(DX_Node *n = node->first; n != 0; n = n->next)
  {
    if(dx_tag_is(n, "Loop"))
    {
      DX_Node fake = {0};
      fake.first = n;
      r.done = 0;
      nv_run_stmts(&r, &fake);
    }
  }
}

internal void
nv_child_counts(Arena *arena, E_Eval obj, NvMatch *m, U64 *indexed_out, U64 *named_out)
{
  DX_Node *expand = dx_child(m->type->node, "Expand");
  DX_Node *smart = dx_child(m->type->node, "SmartPointer");
  if(expand == 0 && smart == 0) { return; }
  NvCtx c = {0};
  nv_ctx_init(&c, m);
  U64 indexed = 0;
  U64 named = 0;
  if(expand != 0)
  {
    for(DX_Node *n = expand->first; n != 0; n = n->next)
    {
      if(!nv_view_ok(n, str8_zero()) || !nv_cond_ok(arena, &c, obj, n)) { continue; }
      if(dx_tag_is(n, "Item") || dx_tag_is(n, "ExpandedItem"))
      {
        if(nv_is_optional(n))
        {
          String8 fmt = {0};
          String8 expr = nv_subst(arena, &c, nv_split_format(dx_trim(n->text), &fmt));
          if(dapd_eval_has_error(e_eval_wrap(obj, expr))) { continue; }
        }
        named += 1;
      }
      else if(dx_tag_is(n, "Synthetic"))
      {
        if(nv_is_optional(n))
        {
          DX_Node *ds = dx_child(n, "DisplayString");
          B32 had_err = 0;
          if(ds != 0) { nv_interpolate_checked(arena, &c, obj, ds->text, 1, &had_err); }
          if(had_err) { continue; }
        }
        named += 1;
      }
      else if(dx_tag_is(n, "ArrayItems") || dx_tag_is(n, "IndexListItems") ||
              dx_tag_is(n, "LinkedListItems") || dx_tag_is(n, "TreeItems"))
      {
        DX_Node *size = dx_child(n, "Size");
        S64 cnt = 0;
        if(size != 0 && nv_int_from_expr(arena, &c, obj, dx_trim(size->text), &cnt) && cnt > 0)
        {
          indexed += (U64)cnt;
        }
      }
    }
  }
  else if(smart != 0 && nv_view_ok(smart, str8_zero()) && nv_cond_ok(arena, &c, obj, smart))
  {
    E_Eval pv = nv_eval(arena, &c, obj, dx_trim(smart->text));
    if(!dapd_eval_has_error(pv) && e_value_eval_from_eval(pv).value.u64 != 0)
    {
      named += 1;
    }
  }
  *indexed_out = indexed;
  *named_out = named;
}

// Returns 1 if the type has an <Expand> or <SmartPointer> node; `hide_raw` is set for HideRawView.
internal B32
nv_expand_view(Arena *arena, E_Eval obj, NvMatch *m, String8 view, NvItemList *out, B32 *hide_raw)
{
  DX_Node *expand = dx_child(m->type->node, "Expand");
  DX_Node *smart = dx_child(m->type->node, "SmartPointer");
  if(expand == 0 && smart == 0) { return 0; }
  *hide_raw = expand != 0 && str8_match(dx_attr(expand, "HideRawView"), str8_lit("true"), StringMatchFlag_CaseInsensitive);
  NvCtx c = {0};
  nv_ctx_init(&c, m);
  if(expand != 0)
  {
    for(DX_Node *n = expand->first; n != 0; n = n->next)
    {
      if(!nv_view_ok(n, view)) { continue; }
      B32 opt = nv_is_optional(n);
      if(dx_tag_is(n, "Item"))
      {
        if(!nv_cond_ok(arena, &c, obj, n)) { continue; }
        String8 fmt = {0};
        String8 expr = nv_subst(arena, &c, nv_split_format(dx_trim(n->text), &fmt));
        if(opt && dapd_eval_has_error(e_eval_wrap(obj, expr))) { continue; }
        NvItem *it = nv_item_push(arena, out);
        if(it == 0) { if(out->more) { break; } continue; }
        it->name = nv_interpolate(arena, &c, obj, dx_attr(n, "Name"), 1);
        it->expr = expr;
        it->fmt = fmt;
      }
      else if(dx_tag_is(n, "ExpandedItem"))
      {
        if(!nv_cond_ok(arena, &c, obj, n)) { continue; }
        String8 fmt = {0};
        String8 expr = nv_subst(arena, &c, nv_split_format(dx_trim(n->text), &fmt));
        if(opt && dapd_eval_has_error(e_eval_wrap(obj, expr))) { continue; }
        NvItem *it = nv_item_push(arena, out);
        if(it == 0) { if(out->more) { break; } continue; }
        it->expanded = 1;
        it->expr = expr;
      }
      else if(dx_tag_is(n, "Synthetic"))
      {
        if(!nv_cond_ok(arena, &c, obj, n)) { continue; }
        DX_Node *ds = dx_child(n, "DisplayString");
        B32 had_err = 0;
        String8 val = ds != 0 ? nv_interpolate_checked(arena, &c, obj, ds->text, 1, &had_err) : str8_zero();
        if(opt && had_err) { continue; }
        NvItem *it = nv_item_push(arena, out);
        if(it == 0) { if(out->more) { break; } continue; }
        it->synthetic = 1;
        it->name = nv_interpolate(arena, &c, obj, dx_attr(n, "Name"), 1);
        it->value = val;
      }
      else if(dx_tag_is(n, "ArrayItems")) { nv_expand_array(arena, &c, obj, n, out); }
      else if(dx_tag_is(n, "IndexListItems")) { nv_expand_index_list(arena, &c, obj, n, out); }
      else if(dx_tag_is(n, "LinkedListItems")) { nv_expand_linked_list(arena, &c, obj, n, out); }
      else if(dx_tag_is(n, "TreeItems")) { nv_expand_tree(arena, &c, obj, n, out); }
      else if(dx_tag_is(n, "CustomListItems")) { nv_expand_custom(arena, &c, obj, n, out); }
      if(out->more) { break; }
    }
  }
  else if(smart != 0 && nv_view_ok(smart, view) && nv_cond_ok(arena, &c, obj, smart))
  {
    E_Eval pv = nv_eval(arena, &c, obj, dx_trim(smart->text));
    if(!dapd_eval_has_error(pv) && e_value_eval_from_eval(pv).value.u64 != 0)
    {
      NvItem *it = nv_item_push(arena, out);
      if(it != 0)
      {
        it->expanded = 1;
        it->expr = push_str8f(arena, "*(%S)", nv_subst(arena, &c, dx_trim(smart->text)));
      }
    }
  }
  return 1;
}

internal B32
nv_expand(Arena *arena, E_Eval obj, NvMatch *m, NvItemList *out, B32 *hide_raw)
{
  return nv_expand_view(arena, obj, m, str8_zero(), out, hide_raw);
}

#endif // DAPD_NATVIS_H