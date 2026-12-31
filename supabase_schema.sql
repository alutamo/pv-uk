create table if not exists public.verified_visitors (
  id bigint generated always as identity primary key,
  lookup_key text not null unique,
  visitor_id text not null,
  ip text not null,
  device_fp text not null,
  country text,
  asn integer,
  as_org text,
  user_agent text,
  utm_source text,
  utm_campaign text,
  fbclid text,
  visits_count integer not null default 1,
  is_blocked boolean not null default false,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '5 days')
);

create index if not exists idx_verified_visitors_last_seen
  on public.verified_visitors (last_seen_at desc);

create index if not exists idx_verified_visitors_expires_at
  on public.verified_visitors (expires_at);

create index if not exists idx_verified_visitors_ip
  on public.verified_visitors (ip);

alter table public.verified_visitors enable row level security;
alter table public.verified_visitors force row level security;

revoke all on public.verified_visitors from anon, authenticated;

create or replace function public.upsert_verified_visitor(
  p_lookup_key text,
  p_visitor_id text,
  p_ip text,
  p_device_fp text,
  p_country text default null,
  p_asn integer default null,
  p_as_org text default null,
  p_user_agent text default null,
  p_utm_source text default null,
  p_utm_campaign text default null,
  p_fbclid text default null,
  p_ttl_days integer default 5
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.verified_visitors (
    lookup_key,
    visitor_id,
    ip,
    device_fp,
    country,
    asn,
    as_org,
    user_agent,
    utm_source,
    utm_campaign,
    fbclid,
    visits_count,
    first_seen_at,
    last_seen_at,
    expires_at
  )
  values (
    p_lookup_key,
    p_visitor_id,
    p_ip,
    p_device_fp,
    p_country,
    p_asn,
    p_as_org,
    p_user_agent,
    p_utm_source,
    p_utm_campaign,
    p_fbclid,
    1,
    now(),
    now(),
    now() + make_interval(days => greatest(1, least(coalesce(p_ttl_days, 5), 180)))
  )
  on conflict (lookup_key) do update set
    visits_count = public.verified_visitors.visits_count + 1,
    last_seen_at = now(),
    country = coalesce(excluded.country, public.verified_visitors.country),
    asn = coalesce(excluded.asn, public.verified_visitors.asn),
    as_org = coalesce(excluded.as_org, public.verified_visitors.as_org),
    utm_source = coalesce(nullif(excluded.utm_source, ''), public.verified_visitors.utm_source),
    utm_campaign = coalesce(nullif(excluded.utm_campaign, ''), public.verified_visitors.utm_campaign),
    fbclid = coalesce(nullif(excluded.fbclid, ''), public.verified_visitors.fbclid);
end;
$$;

revoke all on function public.upsert_verified_visitor(
  text, text, text, text, text, integer, text, text, text, text, text, integer
) from public, anon, authenticated;

grant execute on function public.upsert_verified_visitor(
  text, text, text, text, text, integer, text, text, text, text, text, integer
) to service_role;
