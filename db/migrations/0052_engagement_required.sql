-- Every task belongs to an engagement. Backfill existing unassigned tasks into
-- a Default engagement, then enforce NOT NULL and prevent deleting an
-- engagement that still owns tasks (ON DELETE RESTRICT instead of SET NULL).

DO $$
DECLARE def_id BIGINT;
BEGIN
    IF EXISTS (SELECT 1 FROM tasks WHERE engagement_id IS NULL) THEN
        SELECT id INTO def_id FROM engagements
            WHERE name = 'Default' ORDER BY id LIMIT 1;
        IF def_id IS NULL THEN
            INSERT INTO engagements(name, description, status)
            VALUES ('Default', 'Default engagement for tasks created without an explicit engagement', 'active')
            RETURNING id INTO def_id;
        END IF;
        UPDATE tasks SET engagement_id = def_id WHERE engagement_id IS NULL;
    END IF;
END $$;

ALTER TABLE tasks ALTER COLUMN engagement_id SET NOT NULL;

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_engagement_id_fkey;
ALTER TABLE tasks ADD CONSTRAINT tasks_engagement_id_fkey
    FOREIGN KEY (engagement_id) REFERENCES engagements(id) ON DELETE RESTRICT;
