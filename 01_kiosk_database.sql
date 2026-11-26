-- =========================================================
-- KIOSK INVENTUR APP – DATENBANK SETUP
-- Datei/Abfrage: 01_kiosk_database.sql
-- =========================================================

create extension if not exists pgcrypto;

-- =========================================================
-- 1. BENUTZER / MITARBEITER
-- =========================================================

create table if not exists public.profiles (
    id uuid primary key references auth.users(id) on delete cascade,
    full_name text not null default '',
    role text not null default 'employee'
        check (role in ('admin', 'employee')),
    active boolean not null default true,
    created_at timestamptz not null default now()
);

-- Neue Benutzer automatisch anlegen
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
    insert into public.profiles (id, full_name, role)
    values (
        new.id,
        coalesce(new.raw_user_meta_data->>'full_name', ''),
        'employee'
    );

    return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;

create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();


-- =========================================================
-- 2. WARENGRUPPEN
-- =========================================================

create table if not exists public.categories (
    id uuid primary key default gen_random_uuid(),
    name text not null,
    sort_order integer not null default 0,
    created_at timestamptz not null default now()
);


-- =========================================================
-- 3. ARTIKEL
-- =========================================================

create table if not exists public.products (
    id uuid primary key default gen_random_uuid(),
    category_id uuid references public.categories(id) on delete set null,
    name text not null,
    size text default '',
    barcode text,
    quantity numeric(12,3) not null default 0,
    purchase_price numeric(12,2) not null default 0,
    sale_price numeric(12,2) not null default 0,
    min_stock numeric(12,3) not null default 0,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),

    constraint quantity_nonnegative check (quantity >= 0),
    constraint purchase_price_nonnegative check (purchase_price >= 0),
    constraint sale_price_nonnegative check (sale_price >= 0),
    constraint min_stock_nonnegative check (min_stock >= 0)
);

create index if not exists products_category_id_idx
on public.products(category_id);

create index if not exists products_name_idx
on public.products(name);

create index if not exists products_barcode_idx
on public.products(barcode);


-- =========================================================
-- 4. BESTANDS-HISTORIE
-- =========================================================

create table if not exists public.stock_logs (
    id uuid primary key default gen_random_uuid(),
    product_id uuid references public.products(id) on delete set null,
    user_id uuid references auth.users(id) on delete set null,
    old_quantity numeric(12,3),
    new_quantity numeric(12,3),
    difference numeric(12,3),
    note text default '',
    created_at timestamptz not null default now()
);


-- =========================================================
-- 5. FUNKTION: ADMIN ERKENNEN
-- =========================================================

create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
    select exists (
        select 1
        from public.profiles
        where id = auth.uid()
          and role = 'admin'
          and active = true
    );
$$;


-- =========================================================
-- 6. MITARBEITER DÜRFEN NUR BESTÄNDE ÄNDERN
-- =========================================================

create or replace function public.protect_product_changes()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
    if not public.is_admin() then

        if new.name is distinct from old.name
        or new.category_id is distinct from old.category_id
        or new.size is distinct from old.size
        or new.barcode is distinct from old.barcode
        or new.purchase_price is distinct from old.purchase_price
        or new.sale_price is distinct from old.sale_price
        or new.min_stock is distinct from old.min_stock
        or new.created_at is distinct from old.created_at
        or new.id is distinct from old.id then

            raise exception 'Keine Berechtigung zum Bearbeiten von Artikeln oder Preisen.';
        end if;

    end if;

    new.updated_at = now();
    return new;
end;
$$;

drop trigger if exists protect_product_changes_trigger
on public.products;

create trigger protect_product_changes_trigger
before update on public.products
for each row execute function public.protect_product_changes();


-- =========================================================
-- 7. BESTANDSÄNDERUNGEN AUTOMATISCH PROTOKOLLIEREN
-- =========================================================

create or replace function public.log_stock_changes()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
    if new.quantity is distinct from old.quantity then

        insert into public.stock_logs (
            product_id,
            user_id,
            old_quantity,
            new_quantity,
            difference
        )
        values (
            new.id,
            auth.uid(),
            old.quantity,
            new.quantity,
            new.quantity - old.quantity
        );

    end if;

    return new;
end;
$$;

drop trigger if exists stock_changes_log_trigger
on public.products;

create trigger stock_changes_log_trigger
after update on public.products
for each row execute function public.log_stock_changes();


-- =========================================================
-- 8. ROW LEVEL SECURITY AKTIVIEREN
-- =========================================================

alter table public.profiles enable row level security;
alter table public.categories enable row level security;
alter table public.products enable row level security;
alter table public.stock_logs enable row level security;


-- =========================================================
-- 9. PROFILE RECHTE
-- =========================================================

drop policy if exists "Profiles select" on public.profiles;

create policy "Profiles select"
on public.profiles
for select
to authenticated
using (id = auth.uid() or public.is_admin());


drop policy if exists "Admin profiles update" on public.profiles;

create policy "Admin profiles update"
on public.profiles
for update
to authenticated
using (public.is_admin())
with check (public.is_admin());


-- =========================================================
-- 10. KATEGORIEN RECHTE
-- =========================================================

drop policy if exists "Categories view" on public.categories;

create policy "Categories view"
on public.categories
for select
to authenticated
using (true);


drop policy if exists "Categories admin insert" on public.categories;

create policy "Categories admin insert"
on public.categories
for insert
to authenticated
with check (public.is_admin());


drop policy if exists "Categories admin update" on public.categories;

create policy "Categories admin update"
on public.categories
for update
to authenticated
using (public.is_admin())
with check (public.is_admin());


drop policy if exists "Categories admin delete" on public.categories;

create policy "Categories admin delete"
on public.categories
for delete
to authenticated
using (public.is_admin());


-- =========================================================
-- 11. ARTIKEL RECHTE
-- =========================================================

drop policy if exists "Products view" on public.products;

create policy "Products view"
on public.products
for select
to authenticated
using (true);


drop policy if exists "Products admin insert" on public.products;

create policy "Products admin insert"
on public.products
for insert
to authenticated
with check (public.is_admin());


drop policy if exists "Products update" on public.products;

create policy "Products update"
on public.products
for update
to authenticated
using (public.is_admin() or auth.uid() is not null)
with check (public.is_admin() or auth.uid() is not null);


drop policy if exists "Products admin delete" on public.products;

create policy "Products admin delete"
on public.products
for delete
to authenticated
using (public.is_admin());


-- =========================================================
-- 12. HISTORIE RECHTE
-- =========================================================

drop policy if exists "Stock logs view" on public.stock_logs;

create policy "Stock logs view"
on public.stock_logs
for select
to authenticated
using (public.is_admin());


-- =========================================================
-- 13. START-WARENGRUPPEN
-- =========================================================

insert into public.categories (name, sort_order)
values
    ('Getränke', 1),
    ('Lebensmittel', 2),
    ('Süßigkeiten & Snacks', 3),
    ('Tabakwaren', 4),
    ('Haushaltswaren', 5),
    ('Tiefkühlprodukte', 6),
    ('Zeitschriften', 7),
    ('Telefon & Guthaben', 8),
    ('Sonstiges', 9)
on conflict do nothing;
