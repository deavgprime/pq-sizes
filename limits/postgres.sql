\set ON_ERROR_STOP off
select version();
create table api_keys (id int primary key, public_key varchar(512), signature varchar(512));
-- classical: an RSA-2048 key and signature in base64 are 344 characters each
insert into api_keys values (1, repeat('A', 344), repeat('A', 344));
-- post-quantum: ML-DSA-65 public key is 2604 base64 characters, signature 4412
insert into api_keys values (2, repeat('A', 2604), repeat('A', 4412));
-- the same value with an explicit cast, as some ORMs and hand-written SQL do
insert into api_keys values (3, repeat('A', 2604)::varchar(512), repeat('A', 4412)::varchar(512));
select id, length(public_key) as public_key_len, length(signature) as signature_len from api_keys order by id;
