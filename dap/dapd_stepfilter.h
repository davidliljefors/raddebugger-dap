// .natstepfilter and .natjmc (Just My Code) loader and matcher.

#ifndef DAPD_STEPFILTER_H
#define DAPD_STEPFILTER_H

typedef enum SF_RuleKind
{
  SF_RuleKind_StepFilterFunc, // .natstepfilter <Function> (regex)
  SF_RuleKind_JmcModule,      // .natjmc <Module Name="..."> (wildcard)
  SF_RuleKind_JmcFile,        // .natjmc <File Name="..."> (wildcard)
  SF_RuleKind_JmcFunc,        // .natjmc <Function Name="..." Module="..."> (wildcard)
} SF_RuleKind;

typedef struct SF_Rule SF_Rule;
struct SF_Rule
{
  SF_Rule *next;
  SF_RuleKind kind;
  B32 allow_step_into; // true for <Action>StepInto</Action>
  B32 is_jmc_default;
  String8 pattern;
  String8 module_pattern;
};

typedef struct SF_Source SF_Source;
struct SF_Source
{
  SF_Source *next;
  String8 id;
  String8 kind; // "natstepfilter" | "natjmc" | "jmc-default"
  U64 rule_count;
  B32 is_jmc_default;
};

typedef struct SF_State SF_State;
struct SF_State
{
  Arena *arena;
  SF_Rule *first_rule;
  SF_Rule *last_rule;
  U64 rule_count;
  U64 jmc_default_rule_count;
  SF_Source *first_source;
  SF_Source *last_source;
  B32 jmc_enabled;
  B32 jmc_defaults_loaded;
};

global SF_State sf_state = {0};

internal void
sf_init(void)
{
  if(sf_state.arena == 0)
  {
    sf_state.arena = arena_alloc();
  }
}

internal void
sf_clear(void)
{
  if(sf_state.arena != 0)
  {
    arena_clear(sf_state.arena);
  }
  sf_state.first_rule = sf_state.last_rule = 0;
  sf_state.rule_count = 0;
  sf_state.jmc_default_rule_count = 0;
  sf_state.first_source = sf_state.last_source = 0;
  sf_state.jmc_enabled = 0;
  sf_state.jmc_defaults_loaded = 0;
}

internal SF_Rule *
sf_push_rule(SF_RuleKind kind, B32 allow_step_into, String8 pattern, String8 module_pattern)
{
  sf_init();
  SF_Rule *r = push_array(sf_state.arena, SF_Rule, 1);
  r->kind = kind;
  r->allow_step_into = allow_step_into;
  r->pattern = push_str8_copy(sf_state.arena, pattern);
  r->module_pattern = push_str8_copy(sf_state.arena, module_pattern);
  SLLQueuePush(sf_state.first_rule, sf_state.last_rule, r);
  sf_state.rule_count += 1;
  return r;
}

internal void
sf_enable_jmc_defaults(void)
{
  sf_init();
  sf_state.jmc_enabled = 1;
  if(sf_state.jmc_defaults_loaded) { return; }
  sf_state.jmc_defaults_loaded = 1;
  static const char *default_mods[] = {
    "ntdll.dll", "kernel32.dll", "kernelbase.dll",
    "ucrtbase*.dll", "vcruntime*.dll", "msvcp*.dll", "concrt*.dll",
  };
  static const char *default_funcs[] = {
    "std::*", "__scrt_*", "__crt_*", "_Crt*",
  };
  U64 added = 0;
  for EachIndex(i, ArrayCount(default_mods))
  {
    sf_push_rule(SF_RuleKind_JmcModule, 0, str8_cstring((char *)default_mods[i]), str8_zero())->is_jmc_default = 1;
    added += 1;
  }
  for EachIndex(i, ArrayCount(default_funcs))
  {
    sf_push_rule(SF_RuleKind_JmcFunc, 0, str8_cstring((char *)default_funcs[i]), str8_zero())->is_jmc_default = 1;
    added += 1;
  }
  sf_state.jmc_default_rule_count = added;
  SF_Source *src = push_array(sf_state.arena, SF_Source, 1);
  src->id = push_str8_copy(sf_state.arena, str8_lit("builtin:jmc-defaults"));
  src->kind = str8_lit("jmc-default");
  src->rule_count = added;
  src->is_jmc_default = 1;
  SLLQueuePush(sf_state.first_source, sf_state.last_source, src);
}

internal void
sf_disable_jmc_defaults(void)
{
  sf_state.jmc_enabled = 0;
}

internal U64
sf_active_rule_count(void)
{
  return sf_state.jmc_enabled ? sf_state.rule_count : (sf_state.rule_count - sf_state.jmc_default_rule_count);
}

internal B32
sf_wildcard_match(String8 pat, String8 text, B32 case_insensitive)
{
  U64 pi = 0, ti = 0;
  U64 star_pi = max_U64, star_ti = 0;
  while(ti < text.size)
  {
    if(pi < pat.size && pat.str[pi] == '*')
    {
      star_pi = pi++;
      star_ti = ti;
      continue;
    }
    if(pi < pat.size)
    {
      U8 pc = pat.str[pi];
      U8 tc = text.str[ti];
      if(case_insensitive)
      {
        if(pc == '\\') { pc = '/'; }
        if(tc == '\\') { tc = '/'; }
        pc = lower_from_char(pc);
        tc = lower_from_char(tc);
      }
      if(pc == '?' || pc == tc)
      {
        pi += 1;
        ti += 1;
        continue;
      }
    }
    if(star_pi != max_U64)
    {
      pi = star_pi + 1;
      ti = ++star_ti;
      continue;
    }
    return 0;
  }
  while(pi < pat.size && pat.str[pi] == '*') { pi += 1; }
  return pi == pat.size;
}

internal B32
sf_regex_atom_match(String8 pat, U64 pos, U64 *next_pos, U8 c, B32 ci)
{
  U8 p = pat.str[pos];
  if(p == '.')
  {
    *next_pos = pos + 1;
    return 1;
  }
  if(p == '\\' && pos + 1 < pat.size)
  {
    U8 esc = pat.str[pos + 1];
    *next_pos = pos + 2;
    if(esc == 'd') { return char_is_digit(c, 10); }
    if(esc == 'w') { return char_is_alpha(c) || char_is_digit(c, 10) || c == '_'; }
    if(esc == 's') { return char_is_space(c); }
    return ci ? (lower_from_char(esc) == lower_from_char(c)) : (esc == c);
  }
  if(p == '[')
  {
    U64 i = pos + 1;
    B32 neg = 0;
    if(i < pat.size && pat.str[i] == '^') { neg = 1; i += 1; }
    B32 hit = 0;
    U8 tc = ci ? lower_from_char(c) : c;
    while(i < pat.size && pat.str[i] != ']')
    {
      U8 lo = pat.str[i];
      if(lo == '\\' && i + 1 < pat.size) { lo = pat.str[++i]; }
      if(i + 2 < pat.size && pat.str[i + 1] == '-' && pat.str[i + 2] != ']')
      {
        U8 hi = pat.str[i + 2];
        if(ci) { lo = lower_from_char(lo); hi = lower_from_char(hi); }
        if(tc >= lo && tc <= hi) { hit = 1; }
        i += 3;
      }
      else
      {
        if(ci) { lo = lower_from_char(lo); }
        if(tc == lo) { hit = 1; }
        i += 1;
      }
    }
    *next_pos = (i < pat.size) ? i + 1 : i;
    return neg ? !hit : hit;
  }
  *next_pos = pos + 1;
  return ci ? (lower_from_char(p) == lower_from_char(c)) : (p == c);
}

internal U64
sf_regex_atom_end(String8 pat, U64 pos)
{
  if(pos >= pat.size) { return pos; }
  if(pat.str[pos] == '\\' && pos + 1 < pat.size) { return pos + 2; }
  if(pat.str[pos] == '[')
  {
    U64 i = pos + 1;
    if(i < pat.size && pat.str[i] == '^') { i += 1; }
    while(i < pat.size && pat.str[i] != ']')
    {
      if(pat.str[i] == '\\' && i + 1 < pat.size) { i += 2; }
      else { i += 1; }
    }
    return i < pat.size ? i + 1 : i;
  }
  return pos + 1;
}

internal B32
sf_regex_match_here(String8 pat, U64 pi, String8 text, U64 ti, B32 ci, U32 depth)
{
  if(depth > 256) { return 0; }
  if(pi >= pat.size) { return 1; }
  if(pat.str[pi] == '$' && pi + 1 == pat.size) { return ti == text.size; }
  if(pat.str[pi] == '(')
  {
    U64 close = pi + 1;
    U32 nest = 1;
    while(close < pat.size && nest > 0)
    {
      if(pat.str[close] == '\\' && close + 1 < pat.size) { close += 2; continue; }
      if(pat.str[close] == '(') { nest += 1; }
      else if(pat.str[close] == ')') { nest -= 1; }
      close += 1;
    }
    if(nest == 0)
    {
      U64 inner_end = close - 1;
      U64 tail = close;
      U64 alt_start = pi + 1;
      for(U64 k = pi + 1; k <= inner_end; k += 1)
      {
        if(k < inner_end && pat.str[k] == '\\' && k + 1 < inner_end) { k += 1; continue; }
        if(k == inner_end || pat.str[k] == '|')
        {
          // build sub-pattern = alt + rest
          U8 buf[512];
          U64 alen = k - alt_start;
          U64 tlen = pat.size - tail;
          if(alen + tlen <= sizeof(buf))
          {
            MemoryCopy(buf, pat.str + alt_start, alen);
            MemoryCopy(buf + alen, pat.str + tail, tlen);
            if(sf_regex_match_here(str8(buf, alen + tlen), 0, text, ti, ci, depth + 1)) { return 1; }
          }
          alt_start = k + 1;
        }
      }
      return 0;
    }
  }
  U64 aend = sf_regex_atom_end(pat, pi);
  U8 quant = (aend < pat.size) ? pat.str[aend] : 0;
  if(quant == '*' || quant == '+' || quant == '?')
  {
    U64 after = aend + 1;
    if(after < pat.size && pat.str[after] == '?') { after += 1; }
    U64 max_t = ti;
    if(quant == '?')
    {
      U64 dummy = 0;
      if(ti < text.size && sf_regex_atom_match(pat, pi, &dummy, text.str[ti], ci))
      {
        if(sf_regex_match_here(pat, after, text, ti + 1, ci, depth + 1)) { return 1; }
      }
      return sf_regex_match_here(pat, after, text, ti, ci, depth + 1);
    }
    while(max_t < text.size)
    {
      U64 dummy = 0;
      if(!sf_regex_atom_match(pat, pi, &dummy, text.str[max_t], ci)) { break; }
      max_t += 1;
    }
    U64 min_t = (quant == '+') ? ti + 1 : ti;
    for(U64 cur = max_t; cur >= min_t; cur -= 1)
    {
      if(sf_regex_match_here(pat, after, text, cur, ci, depth + 1)) { return 1; }
      if(cur == 0) { break; }
    }
    return 0;
  }
  if(ti < text.size)
  {
    U64 next_pi = pi;
    if(sf_regex_atom_match(pat, pi, &next_pi, text.str[ti], ci))
    {
      return sf_regex_match_here(pat, next_pi, text, ti + 1, ci, depth + 1);
    }
  }
  return 0;
}

// Visual Studio .natstepfilter regexes match the full string unless unanchored wildcards are used;
// match full string (implicit ^...$) matching VS behavior.
internal B32
sf_regex_full_match(String8 pat, String8 text, B32 ci)
{
  if(pat.size == 0) { return 0; }
  U64 start = (pat.str[0] == '^') ? 1 : 0;
  B32 has_end = (pat.size > start && pat.str[pat.size - 1] == '$');
  if(has_end)
  {
    return sf_regex_match_here(str8_skip(pat, start), 0, text, 0, ci, 0);
  }
  U8 buf[512];
  U64 len = pat.size - start;
  if(len + 1 <= sizeof(buf))
  {
    MemoryCopy(buf, pat.str + start, len);
    buf[len] = '$';
    return sf_regex_match_here(str8(buf, len + 1), 0, text, 0, ci, 0);
  }
  return sf_regex_match_here(str8_skip(pat, start), 0, text, 0, ci, 0);
}

internal U64
sf_load_file(Arena *arena, String8 path, String8 *diag_out)
{
  sf_init();
  Temp scratch = scratch_begin(&arena, 1);
  String8 data = data_from_file_path(scratch.arena, path);
  if(data.size == 0)
  {
    if(diag_out) { *diag_out = str8_lit("failed to read file"); }
    scratch_end(scratch);
    return 0;
  }
  DX_Node *root = dx_parse(scratch.arena, data);
  U64 added = 0;
  String8 kind = str8_lit("natstepfilter");
  for(DX_Node *top = (root != 0 ? root->first : 0); top != 0; top = top->next)
  {
    if(dx_tag_is(top, "StepFilter"))
    {
      kind = str8_lit("natstepfilter");
      for(DX_Node *fn = top->first; fn != 0; fn = fn->next)
      {
        if(!dx_tag_is(fn, "Function")) { continue; }
        DX_Node *name_n = dx_child(fn, "Name");
        DX_Node *mod_n  = dx_child(fn, "ModuleName");
        DX_Node *act_n  = dx_child(fn, "Action");
        String8 name = name_n ? dx_trim(name_n->text) : str8_zero();
        String8 mod  = mod_n  ? dx_trim(mod_n->text)  : str8_zero();
        String8 act  = act_n  ? dx_trim(act_n->text)  : str8_lit("NoStepInto");
        if(name.size == 0) { continue; }
        B32 allow = str8_match(act, str8_lit("StepInto"), StringMatchFlag_CaseInsensitive);
        sf_push_rule(SF_RuleKind_StepFilterFunc, allow, name, mod);
        added += 1;
      }
    }
    else if(dx_tag_is(top, "NonUserCode"))
    {
      kind = str8_lit("natjmc");
      for(DX_Node *n = top->first; n != 0; n = n->next)
      {
        String8 name = dx_trim(dx_attr(n, "Name"));
        String8 mod  = dx_trim(dx_attr(n, "Module"));
        if(name.size == 0) { continue; }
        if(dx_tag_is(n, "Module"))
        {
          sf_push_rule(SF_RuleKind_JmcModule, 0, name, str8_zero());
          added += 1;
        }
        else if(dx_tag_is(n, "File"))
        {
          sf_push_rule(SF_RuleKind_JmcFile, 0, name, str8_zero());
          added += 1;
        }
        else if(dx_tag_is(n, "Function"))
        {
          sf_push_rule(SF_RuleKind_JmcFunc, 0, name, mod);
          added += 1;
        }
      }
    }
  }
  if(added == 0 && diag_out)
  {
    *diag_out = str8_lit("no <StepFilter> or <NonUserCode> rules found");
  }
  else
  {
    SF_Source *src = push_array(sf_state.arena, SF_Source, 1);
    src->id = push_str8_copy(sf_state.arena, path);
    src->kind = kind;
    src->rule_count = added;
    SLLQueuePush(sf_state.first_source, sf_state.last_source, src);
  }
  scratch_end(scratch);
  return added;
}

internal B32
sf_should_skip(String8 proc_name, String8 module_name, String8 file_path)
{
  if(sf_active_rule_count() == 0) { return 0; }
  B32 skip = 0;
  for(SF_Rule *r = sf_state.first_rule; r != 0; r = r->next)
  {
    if(r->is_jmc_default && !sf_state.jmc_enabled) { continue; }
    B32 matched = 0;
    switch(r->kind)
    {
      case SF_RuleKind_StepFilterFunc:
      {
        if(proc_name.size != 0 && sf_regex_full_match(r->pattern, proc_name, 0))
        {
          matched = (r->module_pattern.size == 0) || sf_regex_full_match(r->module_pattern, module_name, 1);
        }
      }break;
      case SF_RuleKind_JmcModule:
      {
        matched = module_name.size != 0 && sf_wildcard_match(r->pattern, module_name, 1);
      }break;
      case SF_RuleKind_JmcFile:
      {
        matched = file_path.size != 0 && sf_wildcard_match(r->pattern, file_path, 1);
      }break;
      case SF_RuleKind_JmcFunc:
      {
        if(proc_name.size != 0 && sf_wildcard_match(r->pattern, proc_name, 0))
        {
          matched = (r->module_pattern.size == 0) || sf_wildcard_match(r->module_pattern, module_name, 1);
        }
      }break;
    }
    if(matched)
    {
      skip = !r->allow_step_into;
    }
  }
  return skip;
}

// Call-stack display: only Just My Code rules apply (step filters are not about frame visibility).
// Module patterns are tried against both the full path and the file name, since .natjmc files use both forms.
internal B32
sf_is_non_user_code(String8 proc_name, String8 module_path, String8 file_path)
{
  if(!sf_state.jmc_enabled) { return 0; }
  String8 module_name = str8_skip_last_slash(module_path);
  B32 non_user = 0;
  for(SF_Rule *r = sf_state.first_rule; r != 0; r = r->next)
  {
    B32 matched = 0;
    switch(r->kind)
    {
      default:{}break;
      case SF_RuleKind_JmcModule:
      {
        matched = module_path.size != 0 && (sf_wildcard_match(r->pattern, module_path, 1) || sf_wildcard_match(r->pattern, module_name, 1));
      }break;
      case SF_RuleKind_JmcFile:
      {
        matched = file_path.size != 0 && sf_wildcard_match(r->pattern, file_path, 1);
      }break;
      case SF_RuleKind_JmcFunc:
      {
        if(proc_name.size != 0 && sf_wildcard_match(r->pattern, proc_name, 0))
        {
          matched = (r->module_pattern.size == 0) ||
                    sf_wildcard_match(r->module_pattern, module_path, 1) || sf_wildcard_match(r->module_pattern, module_name, 1);
        }
      }break;
    }
    if(matched)
    {
      non_user = !r->allow_step_into;
    }
  }
  return non_user;
}

#endif // DAPD_STEPFILTER_H
