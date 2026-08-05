INSERT INTO activities (name) VALUES
('Pre'),
('St.Bc'),
('L. Side'),
('R. Side'),
('90°'),
('Road')
 ON CONFLICT (name) DO NOTHING;